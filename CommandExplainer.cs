using System.Text.RegularExpressions;

namespace ServerPilot;

public sealed record CommandAnalysis(
    string Summary,
    string Impact,
    string RiskLevel,
    List<string> Targets);

/// <summary>
/// Translates arbitrary Linux / Docker / systemd / network shell commands into plain-Chinese
/// semantic summaries and clear impact assessments for non-expert operators.
/// </summary>
public static class CommandExplainer
{
    private static readonly TimeSpan RxTimeout = TimeSpan.FromMilliseconds(120);
    private static readonly RegexOptions RxOpts = RegexOptions.CultureInvariant | RegexOptions.IgnoreCase;

    private sealed record SegmentExplain(string Summary, string Impact, int RiskRank, string? Target);

    public static CommandAnalysis Explain(string? command, CommandGuardMatch? guardMatch = null)
    {
        if (string.IsNullOrWhiteSpace(command))
            return new("空命令", "无操作。", "只读", []);

        var normalized = Regex.Replace(command.Trim(), @"\\\r?\n", " ", RegexOptions.CultureInvariant, RxTimeout);
        var parts = SplitTopLevelSegments(normalized).Take(8).ToList();
        var explained = new List<SegmentExplain>(parts.Count);
        var targets = new List<string>();

        foreach (var rawSeg in parts)
        {
            var seg = ExplainSegment(rawSeg);
            if (seg is null) continue;
            explained.Add(seg);
            if (!string.IsNullOrWhiteSpace(seg.Target) && !targets.Contains(seg.Target, StringComparer.OrdinalIgnoreCase))
                targets.Add(seg.Target);
        }

        if (explained.Count == 0)
            explained.Add(new("执行 Shell 命令", "具体效果取决于脚本内容，请在详情中核对原命令。", 1, null));

        var summary = string.Join("；", explained.Select(x => x.Summary).Distinct(StringComparer.Ordinal).Take(4));
        if (parts.Count > 4 && explained.Count >= 4) summary += " 等";

        var maxRank = explained.Max(x => x.RiskRank);
        if (guardMatch?.Level == "L1") maxRank = 3;
        else if (guardMatch?.Level == "L2" && maxRank < 2) maxRank = 2;

        var riskLevel = maxRank switch
        {
            3 => "毁灭性 (L1)",
            2 => "高危 (L2)",
            1 => "常规写入",
            _ => "只读"
        };

        var impactParts = explained
            .Where(x => !string.IsNullOrWhiteSpace(x.Impact))
            .OrderByDescending(x => x.RiskRank)
            .Select(x => x.Impact)
            .Distinct(StringComparer.Ordinal)
            .Take(3)
            .ToList();

        if (guardMatch is not null && !impactParts.Any(x => x.Contains(guardMatch.Reason, StringComparison.Ordinal)))
            impactParts.Insert(0, guardMatch.Reason);

        var impact = impactParts.Count > 0
            ? string.Join("；", impactParts)
            : (maxRank == 0 ? "只读查询，不会修改系统或文件。" : "可能修改系统配置、服务状态或文件。");

        return new(summary, impact, riskLevel, targets);
    }

    private static IEnumerable<string> SplitTopLevelSegments(string input)
    {
        var sb = new System.Text.StringBuilder();
        char quote = '\0';
        for (var i = 0; i < input.Length; i++)
        {
            var ch = input[i];
            if (quote != '\0')
            {
                if (ch == '\\' && quote == '"' && i + 1 < input.Length) { sb.Append(ch).Append(input[++i]); continue; }
                if (ch == quote) quote = '\0';
                sb.Append(ch);
                continue;
            }
            if (ch is '"' or '\'') { quote = ch; sb.Append(ch); continue; }
            if (ch is ';' or '\n' or '\r' || (ch == '&' && i + 1 < input.Length && input[i + 1] == '&') || (ch == '|' && i + 1 < input.Length && input[i + 1] == '|'))
            {
                if (ch is '&' or '|') i++;
                var s = sb.ToString().Trim();
                sb.Clear();
                if (!string.IsNullOrEmpty(s)) yield return s;
                continue;
            }
            sb.Append(ch);
        }
        var last = sb.ToString().Trim();
        if (!string.IsNullOrEmpty(last)) yield return last;
    }

    private static SegmentExplain? ExplainSegment(string segment)
    {
        // If piped outside quotes, check the rightmost / most impactful command too
        var pipeParts = SplitUnquotedPipe(segment);
        if (pipeParts.Count > 1)
        {
            // If pipeline feeds into xargs rm or sh/bash, prioritize the dangerous sink
            for (var i = pipeParts.Count - 1; i >= 0; i--)
            {
                var p = ExplainSimpleCommand(pipeParts[i]);
                if (p is not null && p.RiskRank >= 2) return p;
            }
            return ExplainSimpleCommand(pipeParts[0]);
        }
        return ExplainSimpleCommand(segment);
    }

    private static List<string> SplitUnquotedPipe(string segment)
    {
        var parts = new List<string>();
        var sb = new System.Text.StringBuilder();
        char quote = '\0';
        for (var i = 0; i < segment.Length; i++)
        {
            var ch = segment[i];
            if (quote != '\0')
            {
                if (quote == '"' && ch == '\\' && i + 1 < segment.Length) { sb.Append(ch).Append(segment[++i]); continue; }
                if (ch == quote) quote = '\0';
                sb.Append(ch);
                continue;
            }
            if (ch == '\\' && i + 1 < segment.Length) { sb.Append(ch).Append(segment[++i]); continue; }
            if (ch is '"' or '\'') { quote = ch; sb.Append(ch); continue; }
            if (ch == '|')
            {
                var s = sb.ToString().Trim();
                sb.Clear();
                if (!string.IsNullOrEmpty(s)) parts.Add(s);
                continue;
            }
            sb.Append(ch);
        }
        var tail = sb.ToString().Trim();
        if (!string.IsNullOrEmpty(tail)) parts.Add(tail);
        return parts;
    }

    private static SegmentExplain? ExplainSimpleCommand(string seg)
    {
        var tokens = Tokenize(seg);
        if (tokens.Count == 0) return null;

        var idx = 0;
        var hasSudo = false;
        while (idx < tokens.Count)
        {
            var t = Unquote(tokens[idx]);
            if (t is "sudo" or "env" or "command" or "nice" or "ionice" or "nohup" or "timeout" or "xargs")
            {
                if (t == "sudo") hasSudo = true;
                idx++;
                while (idx < tokens.Count && (tokens[idx].StartsWith('-') || int.TryParse(tokens[idx], out _)))
                {
                    var opt = tokens[idx++];
                    if (opt is "-u" or "-g" or "-s" or "-n" or "-P" or "-I" or "-d" or "-L" && idx < tokens.Count) idx++;
                }
                continue;
            }
            if (t.Contains('=') && !t.StartsWith('/') && !t.StartsWith('-')) { idx++; continue; }
            break;
        }
        if (idx >= tokens.Count) return null;

        var rawExe = Unquote(tokens[idx]);
        var exe = Path.GetFileName(rawExe.TrimStart('\\')).ToLowerInvariant();
        var args = tokens.Skip(idx + 1).Select(Unquote).ToList();
        var nonFlags = args.Where(a => !a.StartsWith('-')).ToList();
        var sudoTag = hasSudo ? "（管理员权限）" : "";

        // Unwrap sh -c / bash -c "..."
        if (exe is "sh" or "bash" or "dash" or "zsh" && args.Count >= 2 && (args[0] == "-c" || args[0] == "-lc"))
        {
            var inner = Explain(args[1]);
            return new(inner.Summary, inner.Impact, inner.RiskLevel switch { "毁灭性 (L1)" => 3, "高危 (L2)" => 2, "常规写入" => 1, _ => 0 }, inner.Targets.FirstOrDefault());
        }

        // Check shell output redirection (> / >>)
        var redirMatch = Regex.Match(seg, @"(?:^|[^0-9&])(>>?)\s*([^\s;&|]+)", RxOpts, RxTimeout);
        if (redirMatch.Success && exe is "echo" or "printf" or "cat")
        {
            var op = redirMatch.Groups[1].Value;
            var dest = redirMatch.Groups[2].Value;
            var isDev = dest.StartsWith("/dev/", StringComparison.Ordinal);
            if (isDev && !dest.StartsWith("/dev/null", StringComparison.Ordinal))
                return new($"向设备 {dest} 直接写入数据", $"极高风险：可能直接破坏磁盘或设备数据（不可逆）。", 3, dest);
            return new(op == ">>" ? $"向文件 {dest} 追加内容" : $"覆盖写入文件 {dest}", op == ">>" ? $"会在 {dest} 末尾追加配置或内容。" : $"将直接覆盖原文件 {dest} 的内容。", 1, dest);
        }

        switch (exe)
        {
            case "rm":
            {
                var flags = string.Join("", args.Where(a => a.StartsWith('-')));
                var rec = flags.Contains('r') || flags.Contains('R') || args.Any(a => a == "--recursive");
                var force = flags.Contains('f') || args.Any(a => a == "--force");
                var target = nonFlags.FirstOrDefault() ?? "目标文件";
                if (target is "/" or "/*" or "/etc" or "/usr" or "/var" or "/boot" or "/root" or "/home")
                    return new($"删除系统关键目录 {target}", $"毁灭性操作：删除 {target} 将直接破坏操作系统或全部数据，导致服务器彻底瘫痪！", 3, target);
                if (target.Contains('$'))
                    return new($"删除变量路径 {target}", $"高危操作：路径包含变量，若变量为空或异常可能扩大删除范围（不可逆）。", 2, target);
                if (target.StartsWith("/tmp/", StringComparison.Ordinal) || target.StartsWith("/var/tmp/", StringComparison.Ordinal))
                    return new($"清理临时目录 {target}", $"仅清理临时目录中的文件，一般不影响正式业务。", 1, target);
                return new(
                    rec ? $"递归删除目录 {target}{sudoTag}" : $"删除文件 {target}{sudoTag}",
                    rec ? $"将永久删除 {target} 及其下所有子文件和子目录（无法回收站恢复）。" : $"将永久删除文件 {target}{(force ? "（强制且无确认提示）" : "")}。",
                    rec ? 2 : 1, target);
            }

            case "systemctl":
            {
                var sub = nonFlags.ElementAtOrDefault(0)?.ToLowerInvariant() ?? "";
                var unit = nonFlags.ElementAtOrDefault(1) ?? "系统服务";
                var isNetOrSsh = Regex.IsMatch(unit, @"^(sshd?|network(?:ing|Manager)?|firewalld|ufw|iptables|nftables)(?:\.service)?$", RxOpts);
                return sub switch
                {
                    "status" or "is-active" or "is-enabled" or "list-units" or "list-unit-files" or "show" or "cat" =>
                        new($"查看服务 {unit} 运行状态", "只读查询，不会影响服务运行。", 0, unit),
                    "restart" or "reload" =>
                        new($"{(sub == "reload" ? "重载" : "重启")}服务 {unit}{sudoTag}",
                            isNetOrSsh ? $"⚠️ {unit} 属于远程/网络核心服务，重启期间连接会短暂断开，若配置有误可能导致失联。" : $"服务 {unit} 将短暂中断并重新加载（通常持续数秒）。",
                            isNetOrSsh ? 2 : 1, unit),
                    "stop" or "disable" or "mask" =>
                        new($"停止/禁用服务 {unit}{sudoTag}",
                            isNetOrSsh ? $"⚠️ 高危操作：停止或禁用 {unit} 可能导致当前及后续无法通过 SSH 或网络访问该服务器！" : $"服务 {unit} 将停止运行，依赖它的业务会不可用直至重新启动。",
                            isNetOrSsh ? 2 : 1, unit),
                    "start" or "enable" =>
                        new($"启动/启用服务 {unit}{sudoTag}", $"将启动 {unit} 服务并使其恢复对外提供功能。", 1, unit),
                    "reboot" or "poweroff" or "halt" =>
                        new($"执行系统{(sub == "reboot" ? "重启" : "关机")}{sudoTag}", "⚠️ 服务器将立即下线，所有正在运行的业务与 SSH 连接都会中断。", 2, unit),
                    "daemon-reload" =>
                        new($"重新加载 systemd 服务配置{sudoTag}", "刷新服务单元配置文件，不会直接重启已运行的服务。", 1, null),
                    _ => new($"执行 systemctl {sub} {unit}", "将查询或调整 systemd 系统服务状态。", 1, unit)
                };
            }

            case "service":
            {
                var unit = nonFlags.ElementAtOrDefault(0) ?? "服务";
                var sub = nonFlags.ElementAtOrDefault(1)?.ToLowerInvariant() ?? "status";
                if (sub == "status") return new($"查看服务 {unit} 状态", "只读查询，不影响服务。", 0, unit);
                return new($"对服务 {unit} 执行 {sub}{sudoTag}", $"服务 {unit} 状态将发生变更，可能造成短暂中断。", 1, unit);
            }

            case "docker":
            case "podman":
            {
                var sub = nonFlags.ElementAtOrDefault(0)?.ToLowerInvariant() ?? "";
                var target = nonFlags.ElementAtOrDefault(1) ?? "";
                if (sub is "ps" or "images" or "logs" or "inspect" or "stats" or "info" or "version")
                    return new($"查看 {exe} {(string.IsNullOrEmpty(target) ? sub : target)} 信息", "只读查询容器/镜像状态，不影响容器运行。", 0, target);
                if (sub == "compose")
                {
                    var csub = nonFlags.ElementAtOrDefault(1)?.ToLowerInvariant() ?? "";
                    if (csub is "ps" or "logs" or "config")
                        return new($"查看 {exe} compose 状态/日志", "只读查询，不影响容器运行。", 0, null);
                    return new($"执行 {exe} compose {csub}{sudoTag}", csub is "down" ? "将停止并移除编排容器与网络（数据卷若未加 -v 会保留）。" : "将拉取/重建或启停 Compose 服务容器，业务可能短暂重启。", 1, null);
                }
                if (sub is "system" && nonFlags.ElementAtOrDefault(1)?.Equals("prune", StringComparison.OrdinalIgnoreCase) == true)
                    return new($"批量清理未使用的 Docker 资源{sudoTag}", "⚠️ 高危操作：将永久删除未运行的容器、悬空/未用镜像及可能包含的数据卷，无法恢复。", 2, "docker");
                if (sub is "volume" && nonFlags.ElementAtOrDefault(1)?.Equals("prune", StringComparison.OrdinalIgnoreCase) == true)
                    return new($"批量清理未使用的 Docker 数据卷{sudoTag}", "⚠️ 高危操作：未挂载的数据卷将被永久清空，可能导致数据库或业务持久化数据丢失。", 2, "docker-volume");
                return sub switch
                {
                    "restart" or "stop" or "start" => new($"{(sub == "stop" ? "停止" : sub == "start" ? "启动" : "重启")}容器 {target}{sudoTag}", $"容器 {target} 内的应用会{(sub == "start" ? "启动" : "中断或重启")}。", 1, target),
                    "rm" or "rmi" => new($"删除容器/镜像 {target}{sudoTag}", $"将移除容器或镜像 {target}；若为有状态容器，未挂载的数据会丢失。", args.Contains("-f") ? 2 : 1, target),
                    "exec" => new($"在容器 {target} 内执行命令", $"会在运行中的容器 {target} 内部执行命令，具体影响取决于容器内指令。", 1, target),
                    _ => new($"执行 {exe} {sub} {target}".Trim(), "将操作容器或镜像资源。", 1, target)
                };
            }

            case "iptables":
            case "ip6tables":
            {
                if (args.Any(a => a is "-L" or "-S" or "--list" or "--list-rules"))
                    return new($"查看 {exe} 防火墙规则", "只读查询当前防火墙规则，不会改变网络策略。", 0, exe);
                if (args.Any(a => a is "-F" or "--flush" or "-X" or "--delete-chain" or "-Z"))
                    return new($"清空 {exe} 防火墙所有规则{sudoTag}", "⚠️ 高危断网风险：清空规则后若默认策略为 DROP，或清空了端口转发/NAT 规则，可能立即切断 SSH 连接或业务流量！", 2, exe);
                if (args.Any(a => a == "-P") && args.Any(a => a.Equals("DROP", StringComparison.OrdinalIgnoreCase)))
                    return new($"将 {exe} 默认链策略设为 DROP{sudoTag}", "⚠️ 高危断网风险：默认丢弃流量若未先放行 SSH 端口，会立即将您锁在服务器外！", 2, exe);
                return new($"修改 {exe} 防火墙规则{sudoTag}", "将添加或删除防火墙规则，可能影响服务器端口访问。", 1, exe);
            }

            case "ufw":
            {
                var sub = nonFlags.ElementAtOrDefault(0)?.ToLowerInvariant() ?? "";
                if (sub == "status") return new("查看 UFW 防火墙状态", "只读查询，不影响网络。", 0, "ufw");
                if (sub is "disable" or "reset")
                    return new($"关闭或重置 UFW 防火墙{sudoTag}", "⚠️ 高危操作：将撤除所有 UFW 保护规则或恢复默认拦截策略，存在暴露端口或断连风险。", 2, "ufw");
                return new($"调整 UFW 防火墙规则 ({string.Join(' ', nonFlags)}){sudoTag}", "将修改服务器入站/出站端口放行规则。", 1, "ufw");
            }

            case "nft":
                if (seg.Contains("flush", StringComparison.OrdinalIgnoreCase))
                    return new($"清空 nftables 防火墙规则集{sudoTag}", "⚠️ 高危断网风险：会清空全部防火墙和 NAT 规则，可能导致服务器失联。", 2, "nftables");
                return new($"查看或修改 nftables 防火墙", seg.Contains("list", StringComparison.OrdinalIgnoreCase) ? "只读查询防火墙规则。" : "将修改 nftables 防火墙策略。", seg.Contains("list", StringComparison.OrdinalIgnoreCase) ? 0 : 1, "nftables");

            case "reboot" or "shutdown" or "poweroff" or "halt" or "telinit":
                return new($"执行系统{(exe == "reboot" ? "重启" : "关机")} ({exe}){sudoTag}", "⚠️ 高危操作：服务器将立即重启或关机，所有 SSH 连接与线上服务都会中断！", 2, exe);

            case "dd":
            {
                var ofArg = args.FirstOrDefault(a => a.StartsWith("of=", StringComparison.OrdinalIgnoreCase))?[3..];
                if (!string.IsNullOrEmpty(ofArg) && ofArg.StartsWith("/dev/", StringComparison.Ordinal) && !ofArg.StartsWith("/dev/null", StringComparison.Ordinal))
                    return new($"用 dd 直接覆盖块设备 {ofArg}", $"⚠️ 毁灭性操作：将直接覆写磁盘/分区 {ofArg} 的原始扇区，导致整盘数据不可逆销毁！", 3, ofArg);
                return new($"使用 dd 读写数据{(ofArg is not null ? " → " + ofArg : "")}", "将按块复制或生成文件，占用磁盘 I/O。", 1, ofArg);
            }

            case "mkfs" or "mke2fs" or "wipefs" or "blkdiscard":
                return new($"格式化或擦除磁盘分区 ({exe}){sudoTag}", "⚠️ 毁灭性操作：将擦除目标分区/磁盘的全部文件系统与数据（不可恢复）！", 3, nonFlags.FirstOrDefault());

            case "chmod" or "chown":
            {
                var rec = args.Any(a => a == "-R" || a == "--recursive" || (a.StartsWith('-') && !a.StartsWith("--") && a.Contains('R')));
                var target = nonFlags.LastOrDefault() ?? "文件/目录";
                if (rec && target is "/" or "/*" or "/etc" or "/usr" or "/var" or "/bin" or "/sbin")
                    return new($"递归修改系统核心目录 {target} 权限/属主", "⚠️ 极高风险：破坏系统目录权限会导致 sudo、SSH、系统服务全部无法启动！", 3, target);
                return new($"{(exe == "chmod" ? "修改文件权限" : "修改文件属主")}：{target}{sudoTag}", rec ? $"将递归变更 {target} 下所有文件的权限/归属。" : $"将调整 {target} 的访问权限或归属。", rec ? 2 : 1, target);
            }

            case "apt" or "apt-get" or "yum" or "dnf" or "apk" or "pip" or "pip3" or "npm":
            {
                var sub = nonFlags.ElementAtOrDefault(0)?.ToLowerInvariant() ?? "";
                var pkgs = string.Join(' ', nonFlags.Skip(1).Take(3));
                if (sub is "list" or "search" or "show" or "info")
                    return new($"查询软件包信息 ({exe} {sub})", "只读查询，不会安装或卸载软件。", 0, pkgs);
                return new($"使用 {exe} {(sub == "" ? "管理" : sub)} 软件包{(pkgs == "" ? "" : "：" + pkgs)}{sudoTag}",
                    sub is "remove" or "purge" or "autoremove" ? $"将卸载软件包 {pkgs}，可能影响依赖它的服务。" : "将更新软件源或安装/升级软件包，会修改系统软件环境。", 1, pkgs);
            }

            case "kill" or "killall" or "pkill":
            {
                var target = nonFlags.FirstOrDefault() ?? "进程";
                var force = args.Any(a => a == "-9" || a.Equals("-KILL", StringComparison.OrdinalIgnoreCase));
                return new($"{(force ? "强制终止" : "终止")}进程 {target}{sudoTag}", $"目标进程 ({target}) 将立即退出，相关服务或任务会中断。", force ? 2 : 1, target);
            }

            case "cp" or "mv" or "ln":
            {
                var dest = nonFlags.LastOrDefault() ?? "";
                var verb = exe == "mv" ? "移动/重命名" : exe == "ln" ? "创建软链接" : "复制";
                return new($"{verb}文件到 {dest}{sudoTag}", $"将修改目标位置 {dest} 的文件（若目标已存在可能被覆盖）。", 1, dest);
            }

            case "mkdir" or "touch":
                return new($"{(exe == "mkdir" ? "创建目录" : "创建/更新空文件")} {nonFlags.FirstOrDefault() ?? ""}", "仅新建目录或空文件，影响很小。", 1, nonFlags.FirstOrDefault());

            case "tar" or "unzip" or "zip" or "gzip":
            {
                var extract = args.Any(a => a.Contains('x')) || exe == "unzip";
                var file = nonFlags.FirstOrDefault() ?? "归档文件";
                return new($"{(extract ? "解压" : "打包压缩")} {file}", extract ? $"将解压 {file} 内容到目录中，同名文件可能被覆盖。" : $"将生成压缩包 {file}，会占用一定磁盘空间与 CPU。", 1, file);
            }

            case "curl" or "wget":
            {
                var url = nonFlags.FirstOrDefault(a => a.StartsWith("http", StringComparison.OrdinalIgnoreCase)) ?? nonFlags.FirstOrDefault() ?? "";
                var writesFile = args.Any(a => a is "-o" or "-O" || a.StartsWith("--output", StringComparison.Ordinal));
                var isPost = args.Any(a => a is "-X" or "-d" or "--data" or "--data-raw" or "POST" or "PUT" or "DELETE");
                if (writesFile || exe == "wget")
                    return new($"从网络下载文件 {(string.IsNullOrEmpty(url) ? "" : url)}", "将从远程地址下载文件保存到服务器磁盘。", 1, url);
                if (isPost)
                    return new($"向远程接口发送请求 ({url})", "将向外部或本地接口提交数据，可能会触发接口操作。", 1, url);
                return new($"请求/探测网络地址 {(string.IsNullOrEmpty(url) ? "" : url)}", "一般用于检查接口连通性或读取网页响应。", 0, url);
            }

            case "ssh-keygen" or "ssh-copy-id" or "dropbearkey" or "puttygen":
                return new($"生成或分发 SSH 密钥 ({exe}){sudoTag}", "⚠️ 极高风险：会生成新 SSH 密钥或向目标主机写入登录公钥，可能绕过 ServerPilot 权限边界建立直连！", 3, exe);

            case "useradd" or "adduser" or "usermod" or "passwd" or "chpasswd" or "visudo":
                return new($"管理系统账号或登录凭据 ({exe}){sudoTag}", "⚠️ 极高风险：会新建账号、修改登录密码或变更 sudo 提权配置，可能留下绕过面板的登录入口！", 3, nonFlags.FirstOrDefault() ?? exe);

            case "ssh" or "autossh":
                if (args.Any(a => a.StartsWith("-R", StringComparison.Ordinal) || a.StartsWith("-L", StringComparison.Ordinal) || a.StartsWith("-D", StringComparison.Ordinal)))
                    return new($"建立 SSH 端口转发或反向隧道 ({exe})", "⚠️ 极高风险：会在服务器与外部主机之间打通隧道或端口转发，绕过面板网络与审计控制！", 3, exe);
                return new($"发起外部 SSH 连接 ({exe})", "将从该服务器发起出站 SSH 连接。", 1, nonFlags.FirstOrDefault());

            case "sed":
                if (args.Any(a => a == "-i" || a.StartsWith("-i", StringComparison.Ordinal)))
                    return new($"原地修改文本文件 {nonFlags.LastOrDefault() ?? ""}", $"将直接改写文件 {nonFlags.LastOrDefault() ?? ""} 的内容。", 1, nonFlags.LastOrDefault());
                return new("过滤/处理文本输出", "只读流处理，不修改原文件。", 0, nonFlags.LastOrDefault());

            case "find":
                if (args.Any(a => a is "-delete" or "-exec"))
                    return new($"按条件查找并执行操作 ({nonFlags.FirstOrDefault() ?? "."})", "⚠️ 将对匹配到的文件批量执行删除或修改操作。", args.Contains("-delete") ? 2 : 1, nonFlags.FirstOrDefault());
                return new($"搜索目录文件 ({nonFlags.FirstOrDefault() ?? "."})", "只读搜索文件列表，不修改文件。", 0, nonFlags.FirstOrDefault());

            case "cat" or "head" or "tail" or "less" or "more" or "grep" or "egrep" or "fgrep" or "rg" or "ls" or "ll" or "dir" or "stat" or "du" or "df" or "wc" or "file" or "pwd" or "which" or "whereis" or "sha256sum" or "sha512sum" or "sha1sum" or "md5sum" or "cksum" or "b2sum" or "readlink" or "realpath" or "lsattr" or "getfacl":
            {
                var t = nonFlags.FirstOrDefault(x => x.Contains('/'))
                    ?? (exe is "head" or "tail" ? nonFlags.FirstOrDefault(x => !int.TryParse(x, out _)) : null)
                    ?? nonFlags.FirstOrDefault()
                    ?? "";
                return new($"只读查看 {(string.IsNullOrEmpty(t) ? exe : t)}", "纯只读查看命令，不会修改系统配置或任何文件。", 0, t);
            }

            case "ps" or "top" or "htop" or "free" or "uptime" or "uname" or "hostname" or "date" or "whoami" or "id" or "ss" or "netstat" or "ip" or "ifconfig" or "journalctl" or "dmesg" or "lsblk" or "lscpu" or "ping" or "dig" or "nslookup" or "w" or "last" or "ipconfig" or "systeminfo" or "tasklist" or "ver" or "where" or "get-process" or "get-service" or "get-childitem" or "get-content" or "get-netipaddress" or "get-nettcpconnection":
                return new($"查询系统/网络状态 ({exe})", "纯只读状态巡检命令，不会对服务器产生写入或中断影响。", 0, nonFlags.FirstOrDefault());

            case "shutdown" or "restart-computer" or "stop-computer":
                return new($"重启/关闭主机 ({exe})", "⚠️ 高危操作：将重启或关闭目标主机，导致服务和连接中断。", 2, exe);

            case "taskkill" or "stop-process":
                return new($"终止进程 ({exe} {string.Join(' ', nonFlags.Take(2))})".Trim(), "⚠️ 将结束指定进程，可能导致运行中的服务中断。", 2, nonFlags.FirstOrDefault());

            case "sc" or "sc.exe" or "net" or "net.exe" or "stop-service" or "start-service" or "restart-service":
                return new($"管理 Windows 服务/系统配置 ({exe} {string.Join(' ', nonFlags.Take(2))})".Trim(), "将查询或修改 Windows 服务状态或系统配置。", seg.Contains("stop", StringComparison.OrdinalIgnoreCase) || seg.Contains("delete", StringComparison.OrdinalIgnoreCase) ? 2 : 1, nonFlags.FirstOrDefault());

            case "schtasks" or "schtasks.exe" or "wevtutil" or "wevtutil.exe" or "reg" or "reg.exe" or "netsh" or "netsh.exe":
                return new($"Windows 系统管理 ({exe} {string.Join(' ', nonFlags.Take(2))})".Trim(), "涉及 Windows 计划任务、事件日志、注册表或网络防火墙配置。", seg.Contains("delete", StringComparison.OrdinalIgnoreCase) || seg.Contains("cl ", StringComparison.OrdinalIgnoreCase) ? 2 : 1, nonFlags.FirstOrDefault());

            case "for" when !seg.Contains('>', StringComparison.Ordinal):
                return new("遍历巡检文件", "循环执行只读检查（如含写入动作将在后续指令检测）。", 0, nonFlags.FirstOrDefault(x => x.Contains('/')));
        }

        // SSH authorized_keys / .ssh / sshd_config fallback
        if (Regex.IsMatch(seg, @"authorized_keys2?|authorized_principals|/\.ssh\b|sshd_config", RxOpts, RxTimeout))
            return new($"操作 SSH 密钥或登录配置 ({exe})", "⚠️ 极高风险：涉及 SSH 授权公钥、私钥目录或 sshd 登录配置，可能绕过 ServerPilot 建立未受控直连！", 3, exe);

        // Database DROP / TRUNCATE fallback
        if (Regex.IsMatch(seg, @"\b(DROP\s+(DATABASE|TABLE|SCHEMA)|TRUNCATE\s+TABLE|FLUSHALL|FLUSHDB)\b", RxOpts, RxTimeout))
            return new($"执行数据库高危清理/删库操作 ({exe})", "⚠️ 高危操作：可能直接清空或删除数据库/表数据（不可恢复）。", 2, exe);

        return new($"执行命令 {exe}{(nonFlags.Count > 0 ? " " + nonFlags[0] : "")}{sudoTag}", "将执行远程 Shell 指令，如涉及配置或文件修改请展开原命令核对。", 1, nonFlags.FirstOrDefault());
    }

    private static List<string> Tokenize(string seg)
    {
        var tokens = new List<string>();
        var sb = new System.Text.StringBuilder();
        char quote = '\0';
        for (var i = 0; i < seg.Length; i++)
        {
            var ch = seg[i];
            if (quote != '\0')
            {
                if (ch == '\\' && quote == '"' && i + 1 < seg.Length) { sb.Append(seg[++i]); continue; }
                if (ch == quote) { quote = '\0'; continue; }
                sb.Append(ch);
            }
            else
            {
                if (ch is '"' or '\'') quote = ch;
                else if (char.IsWhiteSpace(ch)) { if (sb.Length > 0) { tokens.Add(sb.ToString()); sb.Clear(); } }
                else sb.Append(ch);
            }
        }
        if (sb.Length > 0) tokens.Add(sb.ToString());
        return tokens;
    }

    private static string Unquote(string s) =>
        s.Length >= 2 && ((s[0] == '"' && s[^1] == '"') || (s[0] == '\'' && s[^1] == '\'')) ? s[1..^1] : s;
}
