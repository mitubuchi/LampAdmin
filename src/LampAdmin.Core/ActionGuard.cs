namespace LampAdmin.Core;

/// <summary>操作してよいか。Allowed でも Warnings は確認の画面に出す</summary>
public record Decision(bool Allowed, string Reason, IReadOnlyList<string> Warnings);

/// <summary>
/// 操作の誤りを防ぐ判定。GethPi の RestartGuard は「過半数が生きているか」を見るが、
/// LAMP は 1 台ずつ独立なので、<b>止めたあと戻ってこられるか</b>と<b>何が止まるか</b>を見る
/// </summary>
public static class ActionGuard
{
    public static readonly TimeSpan MaxAge = TimeSpan.FromSeconds(120);

    private static Decision No(string reason) => new(false, reason, []);

    private static Decision? Common(ServerStatus? s, DateTimeOffset now)
    {
        if (s == null) return No("サーバーの状態を読めていない");
        if (now - s.ReceivedAt > MaxAge) return No("状態が古い。再取得してから行う");
        if (s.UpgradeRunning) return No("パッケージの更新中。終わるまで待つ");
        return null;
    }

    public static Decision Service(ServerStatus? s, ServiceVerb verb, string unit, DateTimeOffset now)
    {
        if (Common(s, now) is { } no) return no;
        var svc = s!.Service(unit);
        if (svc == null) return No("そのサービスはこのサーバーに無い");
        if (verb == ServiceVerb.Reload && Ctl.IsDatabase(unit)) return No("DB に再読み込みは無い");
        if (verb == ServiceVerb.Start && svc.IsActive) return No("もう動いている");
        if (verb is ServiceVerb.Stop && svc.Active == "inactive") return No("もう止まっている");
        if (verb == ServiceVerb.Reload && !svc.IsActive) return No("止まっているので再読み込みできない");
        if (verb != ServiceVerb.Stop && s.Configs.FirstOrDefault(c => c.Unit == unit && !c.Ok) is { } bad)
            return No("設定の検査に通っていない: " + bad.Message);

        var w = new List<string>();
        if (verb is ServiceVerb.Stop or ServiceVerb.Restart)
        {
            var during = verb == ServiceVerb.Stop ? "起動し直すまで" : "再起動の間";
            if (Ctl.IsApache(unit)) w.Add(during + "、このサーバーのサイトはすべて開けない");
            else if (Ctl.IsDatabase(unit)) w.Add(during + "、DB を使うサイトはエラーになる。処理中の書き込みは取り消される");
            else w.Add(during + "、PHP のページはエラーになる");
        }
        if (verb == ServiceVerb.Stop && svc.StartsAtBoot) w.Add("自動起動は有効なままなので、OS を再起動するとまた動く");
        return new(true, "", w);
    }

    public static Decision Reboot(ServerStatus? s, DateTimeOffset now)
    {
        if (Common(s, now) is { } no) return no;
        if (s!.Configs.FirstOrDefault(c => !c.Ok) is { } bad)
            return No($"{bad.Unit} の設定の検査に通っていない。いま再起動すると戻ってこない: {bad.Message}");
        var w = new List<string> { "数分の間、このサーバーのサイトはすべて開けない" };
        foreach (var x in s.Services.Where(x => x.IsActive && !x.StartsAtBoot))
            w.Add($"🔴 {x.Name} は自動起動しない設定。再起動のあと、手で起動するまで止まったままになる");
        return new(true, "", w);
    }

    public static Decision Upgrade(ServerStatus? s, UpdateReport? u, bool securityOnly, DateTimeOffset now)
    {
        if (Common(s, now) is { } no) return no;
        if (u == null) return No("先にパッケージの状況を読む");
        if (u.UpgradeRunning) return No("パッケージの更新中。終わるまで待つ");
        var n = securityOnly ? u.SecurityCount : u.Pending.Count;
        if (n == 0) return No(securityOnly ? "セキュリティ更新は無い" : "更新は無い");
        var w = new List<string>
        {
            "Apache・PHP・DB が更新に含まれると、途中でそのサービスが再起動することがある",
            "元の版には戻せない。大事なサーバーでは、先に EBS のスナップショットか DB のバックアップを取る",
            "OS の再起動はしない。設定ファイルは今のものを残す",
        };
        if (s!.Disks.FirstOrDefault(d => d.Mount == "/" && d.UsedPercent >= 90) is { } disk)
            return No($"ディスクの空きが少ない（/ が {disk.UsedPercent}%）。途中で止まる恐れがあるので、先に空ける");
        return new(true, "", w);
    }

    /// <summary>OS の再起動のあと、戻ったと言えるか。起動時刻が変わり、前に動いていたものが動いていること</summary>
    public static bool IsBack(ServerStatus before, ServerStatus after)
    {
        if (before.BootTime == null || after.BootTime == null) return false;
        // uptime から逆算するので 1 秒ほど揺れる
        if ((after.BootTime.Value - before.BootTime.Value).TotalSeconds < 10) return false;
        return before.Services.Where(x => x.IsActive && x.StartsAtBoot).All(x => after.Service(x.Name)?.IsActive == true);
    }
}
