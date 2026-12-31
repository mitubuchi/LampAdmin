using System.Globalization;
using System.Text.RegularExpressions;

namespace LampAdmin.Core;

public class CtlDeniedException(string command) : Exception("サーバーが命令を拒否した: " + command);

public enum ServiceVerb { Start, Stop, Restart, Reload }

/// <summary>
/// サーバー側の lamp-ctl との取り決め。サーバーに送る文字列は<b>ここで組み立てたものだけ</b>にする
/// </summary>
public static partial class Ctl
{
    public const string Status = "status", Updates = "updates", Audit = "audit", ConfigTest = "configtest", Reboot = "reboot";

    [GeneratedRegex(@"\A(httpd|apache2|php-fpm|php[5-9]\.[0-9]-fpm|mariadb|mysqld|mysql)\z")]
    private static partial Regex UnitName();

    [GeneratedRegex(@"\ACVE-[0-9]{4}-[0-9]{4,}\z")]
    private static partial Regex CveId();
    public static bool IsCve(string s) => CveId().IsMatch(s);

    public static bool IsUnit(string s) => UnitName().IsMatch(s);
    public static bool IsApache(string u) => u is "httpd" or "apache2";
    public static bool IsDatabase(string u) => u is "mariadb" or "mysqld" or "mysql";
    public static bool IsPhp(string u) => u.StartsWith("php", StringComparison.Ordinal);

    public static string Upgrade(bool securityOnly) => securityOnly ? "upgrade security" : "upgrade all";

    /// <summary>期間は [from, to)。秒の数字だけを送る</summary>
    public static string WebLog(DateTimeOffset from, DateTimeOffset to)
    {
        long a = from.ToUnixTimeSeconds(), b = to.ToUnixTimeSeconds();
        if (a < 1_000_000_000 || b > 9_999_999_999 || a >= b) throw new ArgumentException("期間の始まりは、終わりより前にしてください");
        return FormattableString.Invariant($"weblog {a} {b}");
    }

    public static string Service(ServiceVerb verb, string unit)
    {
        if (!IsUnit(unit)) throw new ArgumentException("操作を許していないサービス: " + unit);
        if (verb == ServiceVerb.Reload && IsDatabase(unit)) throw new ArgumentException("DB に再読み込みは無い");
        return verb.ToString().ToLowerInvariant() + " " + unit;
    }

    /// <summary>名前&lt;TAB&gt;値… を行ごとに分ける。知らない項目は呼ぶ側が読み飛ばす</summary>
    public static List<string[]> Lines(string output, string command)
    {
        if (output.Trim() == "denied") throw new CtlDeniedException(command);
        return output.Split('\n').Select(l => l.TrimEnd('\r')).Where(l => l.IndexOf('\t') > 0)
            .Select(l => l.Split('\t').Select(v => v == "-" ? "" : v).ToArray()).ToList();
    }

    internal static List<string[]> Lines(string output, string command, string format)
    {
        var lines = Lines(output, command);
        var f = lines.FirstOrDefault(l => l[0] == "format")?[1];
        if (f != format) throw new FormatException($"{command} の答えの形式が違う（{f ?? "format 行が無い"}）。設定ヘルプのスクリプトを流し直してください");
        return lines;
    }

    internal static DateTimeOffset? Time(string s) =>
        long.TryParse(s, NumberStyles.None, CultureInfo.InvariantCulture, out var v) && v < 253402300799 ? DateTimeOffset.FromUnixTimeSeconds(v).ToLocalTime() : null;

    internal static int? Int(string s) => int.TryParse(s, NumberStyles.None, CultureInfo.InvariantCulture, out var v) ? v : null;
}

public record ServiceInfo(string Name, string Active, string Sub, string Enabled)
{
    public bool IsActive => Active is "active" or "reloading";
    public bool StartsAtBoot => Enabled is "enabled" or "enabled-runtime" or "alias" or "generated";
    public string StateText => Active switch
    {
        "active" => "稼働", "reloading" => "再読み込み中", "inactive" => "停止", "failed" => "失敗",
        "activating" => "起動中", "deactivating" => "停止中", _ => Active
    };
    public string BootText => StartsAtBoot ? "自動起動" : "自動起動しない";
}
public record DiskInfo(string Mount, int UsedPercent);
public record ConfigCheck(string Unit, bool Ok, string Message);

public class ServerStatus
{
    /// <summary>管理 PC で受け取った時刻。サーバーの時計のずれに左右されないよう、古さはこちらで見る</summary>
    public DateTimeOffset ReceivedAt { get; set; } = DateTimeOffset.Now;
    public DateTimeOffset? ServerTime { get; private set; }
    public DateTimeOffset? BootTime { get; private set; }
    public string Host { get; private set; } = "";
    public string OsId { get; private set; } = "";
    public string OsVersion { get; private set; } = "";
    public string OsName { get; private set; } = "";
    public string Kernel { get; private set; } = "";
    public string Load { get; private set; } = "";
    public int? Cpus { get; private set; }
    public int? MemoryPercent { get; private set; }
    public string ApacheVersion { get; private set; } = "";
    public string PhpVersion { get; private set; } = "";
    public string DbVersion { get; private set; } = "";
    public string HttpCode { get; private set; } = "";
    public bool? DbAlive { get; private set; }
    public bool UpgradeRunning { get; private set; }
    public List<ServiceInfo> Services { get; } = new();
    public List<DiskInfo> Disks { get; } = new();
    public List<ConfigCheck> Configs { get; } = new();

    public ServiceInfo? Service(string name) => Services.FirstOrDefault(s => s.Name == name);

    public static ServerStatus Parse(string output)
    {
        var s = new ServerStatus();
        foreach (var l in Ctl.Lines(output, Ctl.Status, "lamp-ctl/1"))
            switch (l[0])
            {
                case "host": s.Host = l[1]; break;
                case "time": s.ServerTime = Ctl.Time(l[1]); break;
                case "boot": s.BootTime = Ctl.Time(l[1]); break;
                case "os.id": s.OsId = l[1]; break;
                case "os.version": s.OsVersion = l[1]; break;
                case "os.name": s.OsName = l[1]; break;
                case "kernel": s.Kernel = l[1]; break;
                case "load": s.Load = l[1]; break;
                case "cpus": s.Cpus = Ctl.Int(l[1]); break;
                case "mem": s.MemoryPercent = Ctl.Int(l[1]); break;
                case "disk" when l.Length >= 3 && Ctl.Int(l[2]) is int p: s.Disks.Add(new(l[1], p)); break;
                // 画面から操作するのはここに並んだものなので、取り決めに無い名前は載せない
                case "svc" when l.Length >= 5 && Ctl.IsUnit(l[1]): s.Services.Add(new(l[1], l[2], l[3], l[4])); break;
                case "conf" when l.Length >= 3: s.Configs.Add(new(l[1], l[2] == "ok", l.Length > 3 ? l[3] : "")); break;
                case "apache.version": s.ApacheVersion = l[1]; break;
                case "php.version": s.PhpVersion = l[1]; break;
                case "db.version": s.DbVersion = l[1]; break;
                case "http.code": s.HttpCode = l[1]; break;
                case "db.ping": s.DbAlive = l[1] == "ok"; break;
                case "upgrade.running": s.UpgradeRunning = l[1] == "yes"; break;
            }
        return s;
    }
}

public record PackageInfo(string Name, string Version);
public record PendingUpdate(string Name, string From, string To, bool IsSecurity)
{
    public string Kind => IsSecurity ? "セキュリティ" : "";
}

/// <summary>配布元のセキュリティ勧告 1 件。重要度は勧告に付くもので、CVE ごとではない</summary>
public record Advisory(string Id, string Severity, string Packages, IReadOnlyList<string> Cves)
{
    public int Rank => Severity switch { "critical" => 4, "important" or "high" => 3, "medium" or "moderate" => 2, "low" => 1, _ => 0 };
    public string SeverityText => Rank switch { 4 => "緊急", 3 => "重要", 2 => "中", 1 => "低", _ => "不明" };
}

/// <summary>画面の 1 行。CVE の番号が無い勧告は Cve が空</summary>
public record CveRow(string Cve, Advisory Advisory)
{
    public string Severity => Advisory.SeverityText;
    public Level Level => Advisory.Rank switch { >= 3 => Level.Danger, 2 => Level.Warn, _ => Level.Info };
    public string Packages => Advisory.Packages;
    public string Id => Advisory.Id;
}

public class UpdateReport
{
    public DateTimeOffset ReceivedAt { get; set; } = DateTimeOffset.Now;
    public string Manager { get; private set; } = "";
    /// <summary>一覧を取り寄せられたか。false なら「更新なし」を信じてはいけない</summary>
    public bool Refreshed { get; private set; }
    public bool? RebootRequired { get; private set; }
    public string Held { get; private set; } = "";
    public bool UpgradeRunning { get; private set; }
    public DateTimeOffset? UpgradeStarted { get; private set; }
    public DateTimeOffset? UpgradeFinished { get; private set; }
    public int? UpgradeExit { get; private set; }
    public List<PackageInfo> Packages { get; } = new();
    public List<PendingUpdate> Pending { get; } = new();
    public List<string> Log { get; } = new();
    public string KernelRunning { get; private set; } = "";
    public string KernelNewest { get; private set; } = "";
    public string KernelPackage { get; private set; } = "";
    public string ReleaseCurrent { get; private set; } = "";
    /// <summary>ok / ng。空なら、サーバーが答えていない（道具が古いか、apt）</summary>
    public string AdvisoryState { get; private set; } = "";
    public List<Advisory> Advisories { get; } = new();
    public int CveCount => Advisories.SelectMany(a => a.Cves).Distinct().Count();
    public List<CveRow> CveRows => Advisories.SelectMany(a => a.Cves.Count == 0 ? [new CveRow("", a)] : a.Cves.Select(c => new CveRow(c, a))).ToList();
    public int SecurityCount => Pending.Count(p => p.IsSecurity);

    public static UpdateReport Parse(string output)
    {
        var r = new UpdateReport();
        foreach (var l in Ctl.Lines(output, Ctl.Updates, "lamp-ctl-updates/1"))
            switch (l[0])
            {
                case "pkg.manager": r.Manager = l[1]; break;
                case "refresh": r.Refreshed = l[1] == "ok"; break;
                case "reboot.required": r.RebootRequired = l[1] == "" ? null : l[1] == "yes"; break;
                case "held": r.Held = l[1]; break;
                case "pkg" when l.Length >= 3: r.Packages.Add(new(l[1], l[2])); break;
                case "upg" when l.Length >= 5: r.Pending.Add(new(l[1], l[2], l[3], l[4] == "security")); break;
                case "kernel.running": r.KernelRunning = l[1]; break;
                case "kernel.newest": r.KernelNewest = l[1]; break;
                case "kernel.pkg": r.KernelPackage = l[1]; break;
                case "release.current": r.ReleaseCurrent = l[1]; break;
                case "adv.list": r.AdvisoryState = l[1]; break;
                case "adv" when l.Length >= 5: r.Advisories.Add(new(l[1], l[2], l[3], l[4].Split(' ', StringSplitOptions.RemoveEmptyEntries).Where(Ctl.IsCve).ToList())); break;
                case "upgrade.running": r.UpgradeRunning = l[1] == "yes"; break;
                case "upgrade.started": r.UpgradeStarted = Ctl.Time(l[1]); break;
                case "upgrade.finished": r.UpgradeFinished = Ctl.Time(l[1]); break;
                case "upgrade.exit": r.UpgradeExit = Ctl.Int(l[1]); break;
                case "upglog": r.Log.Add(string.Join('\t', l.Skip(1))); break;
            }
        r.Advisories.Sort((a, b) => a.Rank != b.Rank ? b.Rank - a.Rank : string.CompareOrdinal(b.Id, a.Id));
        r.Pending.Sort((a, b) => a.IsSecurity != b.IsSecurity ? (a.IsSecurity ? -1 : 1) : string.CompareOrdinal(a.Name, b.Name));
        return r;
    }
}

public record ActionResult(string Code, string Message)
{
    public bool Ok => Code == "ok";

    public string Text => Code switch
    {
        "ok" => "完了",
        "busy" => "パッケージの更新中なので、サーバーが断った",
        "missing" => "そのサービスはサーバーに無い",
        "configtest" => "設定の検査に通らないので実行しなかった: " + Message,
        _ => "失敗した: " + Message
    };

    public static ActionResult Parse(string output, string command)
    {
        var l = Ctl.Lines(output, command).FirstOrDefault(x => x[0] == "result");
        if (l == null) throw new FormatException(command + " の答えが分からない");
        return new(l[1], l.Length > 2 ? l[2] : "");
    }
}
