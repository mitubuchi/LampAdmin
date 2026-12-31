namespace LampAdmin.Core;

/// <summary>
/// OS・カーネルが最新かの判定。GethPi の UpdateAssessment を元にした。
/// カーネルは、(1) 配布元に新しい版があるか (2) 入れたのに再起動していないか (3) 上流に新しい修正版があるか、の 3 つで見る
/// </summary>
public class OsAssessment
{
    public List<Finding> Findings { get; } = new();
    /// <summary>一覧の 1 列に出すカーネルの短い言葉</summary>
    public string KernelText { get; private set; } = "未確認";

    public static OsAssessment Evaluate(UpdateReport u, IReadOnlyList<KernelBranch>? upstream, string upstreamError)
    {
        var a = new OsAssessment();
        void Add(Level l, string topic, string text, string fix = "") => a.Findings.Add(new(l, topic, text, fix));
        const string old = "サーバーの道具が古いので読めない。「設定ヘルプ」の「サーバーに導入する」で新しくすると出る";

        if (!u.Refreshed) Add(Level.Warn, "一覧", "配布元の一覧を取り寄せられなかった。新しい版が出ていても、ここには出ていないことがある", "サーバーから外への通信を確かめる");

        // ── カーネル ──
        if (u.KernelRunning == "") Add(Level.Info, "カーネル", old);
        else
        {
            var next = u.Pending.FirstOrDefault(p => p.Name == u.KernelPackage) ?? u.Pending.FirstOrDefault(p => p.Name.StartsWith("linux-image-", StringComparison.Ordinal));
            var waiting = u.KernelNewest != "" && u.KernelNewest != u.KernelRunning;
            if (next != null) { Add(Level.Danger, "カーネル", $"配布元に新しい版がある: {u.KernelRunning} → {next.To}（{next.Name}）", "「パッケージ」のタブから更新し、OS を再起動する"); a.KernelText = "更新あり"; }
            if (waiting) { Add(Level.Warn, "カーネル", $"新しいカーネル {u.KernelNewest} が入っているが、まだ {u.KernelRunning} で動いている", "都合のよい時間に OS を再起動する"); if (next == null) a.KernelText = "再起動待ち"; }
            if (next == null && !waiting && u.KernelNewest != "")
            {
                if (u.Refreshed) { Add(Level.Ok, "カーネル", $"配布元の最新で動いている（{u.KernelRunning}）"); a.KernelText = "最新"; }
                else Add(Level.Info, "カーネル", $"{u.KernelRunning} で動いている。配布元の最新かは分からない");
            }
            if (u.KernelNewest == "" && next == null) Add(Level.Info, "カーネル", $"{u.KernelRunning} で動いている。入っているカーネルのパッケージが分からない");

            var run = KernelReleases.Upstream(u.KernelRunning);
            if (run == null) Add(Level.Info, "カーネル（上流）", $"{u.KernelRunning} は上流の版の番号と対応しない（Ubuntu・Debian など）。配布元の更新で判断する");
            else if (upstream == null) Add(Level.Info, "カーネル（上流）", "kernel.org の情報を取れていない" + (upstreamError == "" ? "" : $"（{upstreamError}）"));
            else
            {
                var b = KernelReleases.Find(upstream, run);
                var ahead = b == null ? 0 : KernelReleases.Read(b.Version)!.Build - run.Build;
                if (b == null || b.IsEol) Add(Level.Warn, "カーネル（上流）", $"{run.Major}.{run.Minor} 系列は、kernel.org の保守が終わっている", "配布元が独自に修正を続けていることがある。配布元の案内を確かめ、新しい系列に移る");
                else if (ahead > 0)
                {
                    Add(Level.Info, "カーネル（上流）", $"上流は {b.Version}（{b.Released:yyyy-MM-dd}）まで出ていて、動いている {run} より {ahead} 版先。その間の修正は、配布元が先に取り込んでいなければまだ入っていない" + (next == null ? "。配布元の更新を待つ" : ""));
                    if (a.KernelText == "最新") a.KernelText = $"最新（上流 +{ahead}）";
                }
                else Add(Level.Ok, "カーネル（上流）", $"上流の {run.Major}.{run.Minor} 系列の最新（{b.Version}）と同じ");
            }
        }

        // ── リリース（Amazon Linux 2023 は版を固定していて、修正の多くは新しいリリースとして来る） ──
        if (u.ReleaseCurrent != "")
        {
            if (u.Pending.FirstOrDefault(p => p.Name == "system-release") is { } rel)
                Add(Level.Warn, "OS のリリース", $"新しいリリースがある: {rel.From} → {rel.To}", "「すべて更新」で上がる");
            else Add(u.Refreshed ? Level.Ok : Level.Info, "OS のリリース", u.Refreshed ? $"最新（{u.ReleaseCurrent}）" : $"{u.ReleaseCurrent}。最新かは分からない");
        }

        // ── 脆弱性 ──
        if (u.AdvisoryState == "ok")
        {
            if (u.Advisories.Count == 0) Add(u.Refreshed ? Level.Ok : Level.Info, "脆弱性", u.Refreshed ? "修正が出ているのに入っていないものは無い" : "一覧に出ているものは無いが、一覧が古いことがある");
            else Add(u.Advisories.Any(x => x.Rank >= 3) ? Level.Danger : Level.Warn, "脆弱性",
                $"修正が出ているのに入っていない脆弱性が {u.CveCount} 件（勧告 {u.Advisories.Count} 件。いちばん重いものは「{u.Advisories.MaxBy(x => x.Rank)!.SeverityText}」）", "「セキュリティ更新だけ入れる」で直す。カーネルのものは、そのあと OS の再起動も要る");
        }
        else if (u.AdvisoryState == "ng") Add(Level.Warn, "脆弱性", "勧告の一覧を読めなかった。脆弱性が無いという意味ではない", "時間をおいて、もう一度確かめる");
        else if (u.Manager == "apt") Add(Level.Info, "脆弱性", "この OS では CVE の番号ごとの一覧を出せない。セキュリティ更新の件数で判断する");
        else Add(Level.Info, "脆弱性", old);

        // ── パッケージ・再起動 ──
        if (u.SecurityCount > 0) Add(Level.Danger, "パッケージ", $"セキュリティ更新が {u.SecurityCount} 件ある（全部で {u.Pending.Count} 件）", "「パッケージ」のタブから更新する");
        else if (u.Refreshed) Add(u.Pending.Count > 0 ? Level.Info : Level.Ok, "パッケージ", u.Pending.Count > 0 ? $"更新が {u.Pending.Count} 件ある（セキュリティ更新は無い）" : "更新待ちは無い");
        if (u.Held != "") Add(Level.Info, "保留", "更新を止めている: " + u.Held);
        if (u.RebootRequired == true) Add(Level.Warn, "再起動", "OS の再起動が要る（更新前のカーネルや部品が動いたまま）", "都合のよい時間に OS を再起動する");
        else if (u.RebootRequired == false) Add(Level.Ok, "再起動", "不要");
        else Add(Level.Info, "再起動", "要るかどうか分からない");

        var sorted = a.Findings.OrderByDescending(f => f.Level).ToList();
        a.Findings.Clear(); a.Findings.AddRange(sorted);
        return a;
    }
}
