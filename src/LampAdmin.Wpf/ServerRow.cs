using System.ComponentModel;
using LampAdmin.Core;

namespace LampAdmin.Wpf;

/// <summary>一覧の 1 行。読めたものを持ち、表示の文字を作る</summary>
public class ServerRow(ServerEntry entry) : INotifyPropertyChanged
{
    public event PropertyChangedEventHandler? PropertyChanged;

    public ServerEntry Entry { get; } = entry;
    public ServerStatus? Status { get; private set; }
    public UpdateReport? Updates { get; private set; }
    public AuditReport? Audit { get; private set; }
    public List<SiteResult> Sites { get; private set; } = [];
    public string Error { get; private set; } = "";
    public string Busy { get; private set; } = "";
    public bool IsIdle => Busy == "";
    /// <summary>操作（再起動・更新など）は 1 台につき 1 つずつ</summary>
    public bool Operating { get; set; }

    public void SetStatus(ServerStatus s) { Status = s; Error = ""; Changed(); }
    public void SetError(string e) { Error = e; Changed(); }
    public OsAssessment? OsState { get; private set; }
    public void SetUpdates(UpdateReport u, IReadOnlyList<KernelBranch>? upstream, string upstreamError)
    {
        Updates = u;
        Cves = u.CveRows;       // 毎回作り直すと、自動更新のたびに画面の選択が外れる
        OsState = OsAssessment.Evaluate(u, upstream, upstreamError);
        Judge(); Changed();
    }
    public void SetAudit(AuditReport a) { Audit = a; Judge(); Changed(); }
    public void SetSites(List<SiteResult> s) { Sites = s; Changed(); }
    public void SetBusy(string b) { Busy = b; Changed(); }
    private void Changed() => PropertyChanged?.Invoke(this, new(null));

    public string Name => Entry.Name;
    public string Os => Status?.OsName ?? "";
    public string Apache => State(Ctl.IsApache);
    // PHP-FPM が無ければ、Apache に組み込まれた PHP の版だけを出す
    public string Php => Status == null ? "" : Status.Services.Any(s => Ctl.IsPhp(s.Name)) ? State(Ctl.IsPhp) : Status.PhpVersion == "" ? "無し" : "組み込み";
    public string Db => Status?.DbAlive == false && State(Ctl.IsDatabase) == "稼働" ? "応答なし" : State(Ctl.IsDatabase);
    public string Site => Sites.Count == 0 ? "" : $"{Sites.Count(s => s.Ok)}/{Sites.Count}";
    public string Disk => Status == null || Status.Disks.Count == 0 ? "" : Status.Disks.Max(d => d.UsedPercent) + "%";
    public string Memory => Status?.MemoryPercent is int m ? m + "%" : "";
    public string Pending => Updates == null ? "未確認" : $"{Updates.Pending.Count}（うちセキュリティ {Updates.SecurityCount}）";
    public string Kernel => OsState?.KernelText ?? "未確認";
    public IReadOnlyList<Finding> OsFindings => OsState?.Findings ?? [];
    public IReadOnlyList<CveRow> Cves { get; private set; } = [];
    public string OsSummary => Updates is not { } u ? "まだ読んでいません。「更新を確かめる」を押してください（1〜3 分かかることがあります）"
        : $"{u.ReceivedAt:HH:mm} 時点　{Os}　カーネル {(u.KernelRunning != "" ? u.KernelRunning : Status?.Kernel)}";
    public string CveSummary => Updates is not { } u ? "脆弱性" : u.AdvisoryState switch
    {
        "ok" => $"修正が出ているのに入っていない脆弱性: {u.CveCount} 件",
        "ng" => "脆弱性: 一覧を読めなかった",
        _ => u.Manager == "apt" ? "脆弱性: この OS では CVE ごとの一覧を出せない" : "脆弱性: サーバーの道具が古いので読めない"
    };
    public WebLogReport? Web { get; set; }
    public string Security => Audit == null ? "未確認" : $"危険 {Findings.Count(f => f.Level == Core.Level.Danger)}・注意 {Findings.Count(f => f.Level == Core.Level.Warn)}";
    public string Note => Busy != "" ? Busy : Error;
    public string Fetched => Status?.ReceivedAt.ToString("HH:mm:ss") ?? "";

    private string State(Func<string, bool> kind)
    {
        if (Status == null) return "";
        var l = Status.Services.Where(s => kind(s.Name)).ToList();
        if (l.Count == 0) return "無し";
        return (l.FirstOrDefault(s => !s.IsActive) ?? l[0]).StateText;
    }

    public Level? Level
    {
        get
        {
            if (Error != "") return Core.Level.Danger;
            if (Status == null) return null;
            if (Status.Services.Any(s => !s.IsActive && s.StartsAtBoot) || Status.DbAlive == false && Status.Services.Any(s => Ctl.IsDatabase(s.Name) && s.IsActive)
                || Status.Configs.Any(c => !c.Ok) || Sites.Any(s => !s.Ok) || Status.Disks.Any(d => d.UsedPercent >= 95)) return Core.Level.Danger;
            if (Status.Disks.Any(d => d.UsedPercent >= 85) || Status.MemoryPercent >= 92 || Findings.Any(f => f.Level == Core.Level.Danger)) return Core.Level.Warn;
            return Core.Level.Ok;
        }
    }
    public string LevelText => Level switch { Core.Level.Danger => "異常", Core.Level.Warn => "注意", Core.Level.Ok => "正常", _ => "未取得" };

    public IReadOnlyList<Finding> Findings { get; private set; } = [];
    private void Judge() => Findings = Audit == null ? [] : SecurityAssessment.Evaluate(Audit, Updates, DateTimeOffset.Now);
    public IReadOnlyList<ServiceInfo> Services => Status?.Services ?? [];
    public IReadOnlyList<PendingUpdate> PendingList => Updates?.Pending ?? [];
    public IReadOnlyList<PackageInfo> Packages => Updates?.Packages ?? [];
    public string UpgradeLog => Updates == null ? "" : string.Join("\n", Updates.Log);

    public string Summary
    {
        get
        {
            if (Status is not { } s) return Error;
            var l = new List<string>
            {
                $"{s.Host}　{s.OsName}　カーネル {s.Kernel}",
                $"起動 {s.BootTime:yyyy-MM-dd HH:mm}　負荷 {s.Load}（{s.Cpus} コア）　メモリー {s.MemoryPercent}%　ディスク {string.Join("・", s.Disks.Select(d => $"{d.Mount} {d.UsedPercent}%"))}",
                $"Apache: {Or(s.ApacheVersion)}　PHP: {Or(s.PhpVersion)}　DB: {Or(s.DbVersion)}",
                $"サーバーの中から http://127.0.0.1/ : {(s.HttpCode is "" or "000" ? "答えなし" : s.HttpCode)}　DB の応答: {(s.DbAlive switch { true => "あり", false => "なし", _ => "-" })}"
            };
            l.AddRange(s.Configs.Select(c => $"設定の検査 {c.Unit}: {(c.Ok ? "OK" : "🔴 " + c.Message)}"));
            l.AddRange(Sites.Select(x => $"{(x.Ok ? "✅" : "❌")} {x.Url}　{x.Text}"));
            return string.Join("\n", l);
        }
    }
    private static string Or(string s) => s == "" ? "-" : s;

    public string PackageSummary
    {
        get
        {
            if (Updates is not { } u) return "まだ読んでいません。「更新を確かめる」を押してください（配布元に問い合わせるので 1〜3 分かかることがあります）";
            var t = $"{u.ReceivedAt:HH:mm} 時点: 更新 {u.Pending.Count} 件（うちセキュリティ {u.SecurityCount} 件）　OS の再起動: {(u.RebootRequired switch { true => "必要", false => "不要", _ => "分からない" })}";
            if (!u.Refreshed) t += "　⚠ 一覧を取り寄せられなかったので、件数は古いことがある";
            if (u.Held != "") t += "　止めてあるもの: " + u.Held;
            if (u.UpgradeFinished is { } f) t += $"\n前回の更新: {f:yyyy-MM-dd HH:mm} {(u.UpgradeExit == 0 ? "成功" : $"🔴 失敗（{u.UpgradeExit}）")}";
            return t;
        }
    }
}
