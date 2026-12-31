using System.Collections.ObjectModel;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Threading;
using LampAdmin.Core;

namespace LampAdmin.Wpf;

public partial class MainWindow : Window
{
    private readonly string _path = ServerRegistry.DefaultPath;
    private readonly ServerRegistry _registry = new();
    private readonly ObservableCollection<ServerRow> _rows = [];
    private readonly LampSsh _ssh;
    private readonly DispatcherTimer _timer = new() { Interval = TimeSpan.FromSeconds(60) };
    private readonly CancellationTokenSource _closing = new();
    /// <summary>何台も同時に読むので、1 回の操作でパスフレーズを聞くのは 1 度だけにする</summary>
    private bool _mayAsk;
    private readonly bool _loadFailed;

    public MainWindow()
    {
        InitializeComponent();
        try { _registry = ServerRegistry.Load(_path); }
        catch (Exception ex)
        {
            // 読めないまま保存すると、元の一覧を空で上書きしてしまう
            _loadFailed = true;
            Write("🔴 " + _path + " を読めない。直すまで追加・編集はできない: " + ex.Message);
        }
        _ssh = new(_registry.EffectiveKeyPath, _registry.EffectiveKnownHostsPath) { PassphraseProvider = AskPassphraseAsync };
        foreach (var s in _registry.Servers) _rows.Add(new(s));
        Servers.ItemsSource = _rows;
        if (_rows.Count > 0) Servers.SelectedIndex = 0;

        Loaded += async (_, _) =>
        {
            if (_rows.Count == 0) Write("サーバーがまだありません。「設定ヘルプ」の手順でサーバーを用意し、「サーバーを追加」で登録してください");
            else await RefreshAllAsync(true);
        };
        // 鍵を読む前の自動更新では繋がない（席を外している間にパスフレーズの窓を出さない）
        _timer.Tick += async (_, _) => { if (Auto.IsChecked == true && _ssh.IsKeyLoaded) await RefreshAllAsync(false); };
        _timer.Start();
        Closing += (_, e) =>
        {
            if (_rows.Any(r => r.Operating) && MessageBox.Show(this, "操作の途中です。閉じても、サーバーに送った命令は止まりません。結果を見届けずに閉じますか？", Title,
                    MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No) != MessageBoxResult.Yes) e.Cancel = true;
        };
        Closed += (_, _) => { _timer.Stop(); _closing.Cancel(); _ssh.Dispose(); };
    }

    private ServerRow? Row => Servers.SelectedItem as ServerRow;

    private void Write(string text)
    {
        Log.AppendText($"{DateTime.Now:HH:mm:ss}  {text}\n");
        Log.ScrollToEnd();
    }

    private Task<string?> AskPassphraseAsync(string keyPath) => Dispatcher.InvokeAsync(() =>
    {
        if (!_mayAsk) return null;
        _mayAsk = false;
        return PromptWindow.Passphrase(this, keyPath);
    }).Task;

    // ─── 読む ───

    private async Task RefreshAllAsync(bool byUser)
    {
        if (byUser) _mayAsk = true;
        await Task.WhenAll(_rows.Where(r => r.IsIdle && !r.Operating).ToList().Select(RefreshAsync));
    }

    private async Task<bool> RefreshAsync(ServerRow r)
    {
        try
        {
            var sites = Task.WhenAll(r.Entry.Urls.Select(u => SiteProbe.CheckAsync(u, _closing.Token)));
            try
            {
                var status = await _ssh.StatusAsync(r.Entry, _closing.Token);
                // 一覧を差し替えると選択が外れるので、同じ名前を選び直す
                var picked = r == Row ? (ServiceGrid.SelectedItem as ServiceInfo)?.Name : null;
                r.SetStatus(status);
                if (picked != null) ServiceGrid.SelectedItem = status.Service(picked);
            }
            finally { r.SetSites([.. await sites]); }
            return true;
        }
        catch (Exception ex)
        {
            if (!_closing.IsCancellationRequested) r.SetError(ex.Message);
            return false;
        }
    }

    /// <summary>1 台の作業を 1 つだけ走らせる。失敗は記録に出す</summary>
    private async Task WorkAsync(ServerRow r, string what, Func<Task> work)
    {
        if (r.Operating || !r.IsIdle) return;
        r.Operating = true;
        _mayAsk = true;
        r.SetBusy(what);
        try { await work(); }
        catch (OperationCanceledException) when (_closing.IsCancellationRequested) { }
        catch (Exception ex) { Write($"❌ {r.Name}: {what} — {ex.Message}"); }
        finally { r.Operating = false; r.SetBusy(""); }
    }

    private async Task ReadUpdatesAsync(ServerRow r)
    {
        var upstream = UpstreamAsync();
        var report = await _ssh.UpdatesAsync(r.Entry, _closing.Token);
        await upstream;
        r.SetUpdates(report, _upstream, _upstreamError);
        Write($"{r.Name}: 更新 {r.Updates!.Pending.Count} 件（うちセキュリティ {r.Updates.SecurityCount} 件）" + (r.Updates.Refreshed ? "" : "　⚠ 一覧を取り寄せられなかった"));
    }

    private List<KernelBranch>? _upstream;
    private string _upstreamError = "";
    private DateTime _upstreamAt;

    /// <summary>kernel.org は 6 時間に 1 度だけ読む。読めなくても、サーバーの結果は出す</summary>
    private async Task UpstreamAsync()
    {
        if (_upstream != null && DateTime.Now - _upstreamAt < TimeSpan.FromHours(6)) return;
        try { _upstream = await KernelReleases.FetchAsync(_closing.Token); _upstreamAt = DateTime.Now; _upstreamError = ""; }
        catch (Exception ex) { _upstream = null; _upstreamError = ex.Message; }
    }

    private void OpenCve_Click(object s, RoutedEventArgs e)
    {
        if (CveGrid.SelectedItem is not CveRow { Cve: var id } || !Ctl.IsCve(id)) { Write("先に CVE の行を選んでください"); return; }
        try { System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("https://nvd.nist.gov/vuln/detail/" + id) { UseShellExecute = true }); }
        catch (System.ComponentModel.Win32Exception ex) { Write("❌ ブラウザーを開けない: " + ex.Message); }
    }

    private async void Refresh_Click(object s, RoutedEventArgs e) => await RefreshAllAsync(true);

    private async void Updates_Click(object s, RoutedEventArgs e)
    {
        if (Row is { } r) await WorkAsync(r, "更新を確かめている…", () => ReadUpdatesAsync(r));
    }

    private async void Audit_Click(object s, RoutedEventArgs e)
    {
        if (Row is { } r) await WorkAsync(r, "セキュリティチェック中…", async () =>
        {
            await ReadUpdatesAsync(r);
            r.SetAudit(await _ssh.AuditAsync(r.Entry, _closing.Token));
            Write($"{r.Name}: セキュリティチェック — {r.Security}");
        });
    }

    private void CopyAudit_Click(object s, RoutedEventArgs e)
    {
        if (Row is not { Audit: { } a } r) return;
        var text = $"{r.Name} セキュリティチェック {a.ReceivedAt:yyyy-MM-dd HH:mm}\n" +
                   string.Join("\n", r.Findings.Select(f => $"[{f.Mark}] {f.Topic}: {f.Text}" + (f.Fix == "" ? "" : "\n    → " + f.Fix)));
        try { Clipboard.SetText(text); Write("結果をコピーした"); }
        catch (System.Runtime.InteropServices.ExternalException) { Write("❌ クリップボードをほかのアプリが使っていてコピーできなかった"); }
    }

    // ─── アクセスログ ───

    private void WebPreset_Changed(object s, SelectionChangedEventArgs e)
    {
        if (WebRange == null) return;       // 作っている途中に呼ばれる
        WebRange.IsEnabled = (string)((ComboBoxItem)WebPreset.SelectedItem).Tag == "0";
        if (!WebRange.IsEnabled || WebFromDate.SelectedDate != null) return;
        WebFromDate.SelectedDate = DateTime.Today.AddDays(-1);
        WebToDate.SelectedDate = DateTime.Today;
    }

    /// <summary>この PC の時刻で読む。直せないときは null</summary>
    private (DateTimeOffset From, DateTimeOffset To)? WebPeriod()
    {
        var days = int.Parse((string)((ComboBoxItem)WebPreset.SelectedItem).Tag);
        if (days > 0) { var now = DateTimeOffset.Now; return (now.AddDays(-days), now); }
        static DateTimeOffset? At(DatePicker d, TextBox t) => d.SelectedDate is { } day && TimeOnly.TryParseExact(t.Text.Trim(), ["H:mm", "HH:mm"], out var time) ? new DateTimeOffset(day.Date + time.ToTimeSpan()) : null;
        if (At(WebFromDate, WebFromTime) is not { } from || At(WebToDate, WebToTime) is not { } to) { Write("期間の日付と時刻（例 09:30）を入れてください"); return null; }
        if (from >= to) { Write("期間の始まりは、終わりより前にしてください"); return null; }
        return (from, to);
    }

    private async void Web_Click(object s, RoutedEventArgs e)
    {
        if (Row is not { } r || WebPeriod() is not { } p) return;
        await WorkAsync(r, "アクセスログを調べている…", async () =>
        {
            try { r.Web = await _ssh.WebLogAsync(r.Entry, p.From, p.To, _closing.Token); }
            catch (CtlDeniedException) { throw new InvalidOperationException("サーバーの道具が古い。「設定ヘルプ」の「サーバーに導入する」で新しくしてください"); }
            Write($"{r.Name}: アクセスログ — 怪しいもの {r.Web.Hits:N0} 件（要確認 {r.Web.Success:N0} 件）" + (r.Web.Done == "ok" ? "" : "　⚠ 最後まで調べられなかった"));
            if (r == Row) ShowWeb(true);
        });
    }

    private bool _webFilling;
    private void WebFilter_Changed(object s, RoutedEventArgs e) { if (!_webFilling) ShowWeb(false); }

    private void ShowWeb(bool refill)
    {
        var w = Row?.Web;
        if (refill)
        {
            _webFilling = true;
            WebKind.Items.Clear();
            WebKind.Items.Add(new ComboBoxItem { Content = "すべての種類", Tag = "" });
            foreach (var c in w?.Counts ?? []) WebKind.Items.Add(new ComboBoxItem { Content = $"{WebLogReport.KindName(c.Kind)}（{c.Count:N0}）", Tag = c.Kind });
            WebKind.SelectedIndex = 0;
            _webFilling = false;
        }
        var kind = (WebKind.SelectedItem as ComboBoxItem)?.Tag as string ?? "";
        WebGrid.ItemsSource = w?.Events.Where(x => (kind == "" || x.Kind == kind) && (WebSuccess.IsChecked != true || x.Level == Level.Danger)).ToList();
        WebIps.ItemsSource = w?.Ips;
        WebSummary.Text = w == null ? "Apache のアクセスログから、怪しいアクセスだけを抜き出します。期間を選んで「調べる」を押してください（ログは読むだけです。量によって数分かかります）"
            : string.Join("\n", w.Notes.Select(n => "⚠ " + n).Prepend(w.Summary));
    }

    private void WebSave_Click(object s, RoutedEventArgs e)
    {
        if (Row is not { Web: { Done: "ok" } w } r) { Write("先に「調べる」を押してください"); return; }
        var host = System.Text.RegularExpressions.Regex.Replace(r.Entry.Host, "[^A-Za-z0-9.-]", "-");
        var d = new Microsoft.Win32.SaveFileDialog
        {
            FileName = $"weblog-{host}-{w.From:yyyyMMddHHmm}-{w.To:yyyyMMddHHmm}.csv",
            Filter = "怪しいアクセス（表示中のもの）|*.csv|IP ごとの集計|*.csv"
        };
        if (d.ShowDialog(this) != true) return;
        // 並べ替えたなら、見えている順で保存する
        var text = d.FilterIndex == 2 ? WebLogReport.IpsCsv(WebIps.Items.OfType<WebIp>()) : WebLogReport.EventsCsv(WebGrid.Items.OfType<WebEvent>());
        try
        {
            System.IO.File.WriteAllText(d.FileName, text, new System.Text.UTF8Encoding(true));     // BOM が無いと Excel で日本語が化ける
            Write("保存した: " + d.FileName);
        }
        catch (Exception ex) when (ex is System.IO.IOException or UnauthorizedAccessException) { Write("❌ 保存できない（ほかのアプリで開いていないか）: " + ex.Message); }
    }

    // ─── 操作 ───

    /// <summary>押した瞬間に読み直して判定し、確かめてもらう。typed は名前を打ち込ませる</summary>
    private async Task<bool> ConfirmAsync(ServerRow r, string what, Func<Decision> judge, bool typed)
    {
        if (!await RefreshAsync(r)) { Write($"❌ {r.Name}: {what} — 状態を読めないので取りやめた: {r.Error}"); return false; }
        var d = judge();
        if (!d.Allowed)
        {
            Write($"{r.Name}: {what} — できない: {d.Reason}");
            MessageBox.Show(this, d.Reason, $"{what} はできません", MessageBoxButton.OK, MessageBoxImage.Information);
            return false;
        }
        if (d.Warnings.Count > 0)
        {
            var text = $"{r.Name}（{r.Entry.Host}）: {what}\n\n" + string.Join("\n", d.Warnings.Select(w => "・" + w));
            var yes = typed
                ? PromptWindow.Typed(this, what, text, r.Name)
                : MessageBox.Show(this, text + "\n\n実行しますか？", what, MessageBoxButton.OKCancel, MessageBoxImage.Warning, MessageBoxResult.Cancel) == MessageBoxResult.OK;
            if (!yes) { Write($"{r.Name}: {what} — 取りやめた"); return false; }
            // 確認の窓を開いたまま時間がたっていたら、古い判定では送らない
            if (!judge().Allowed) { Write($"{r.Name}: {what} — 確認の間に状態が古くなった。もう一度押してください"); return false; }
        }
        return true;
    }

    private async void Service_Click(object s, RoutedEventArgs e)
    {
        if (Row is not { } r) return;
        if (ServiceGrid.SelectedItem is not ServiceInfo svc) { Write("先にサービスを選んでください"); return; }
        var verb = Enum.Parse<ServiceVerb>((string)((Button)s).Tag);
        var unit = svc.Name;
        var what = unit + " の" + verb switch { ServiceVerb.Start => "起動", ServiceVerb.Stop => "停止", ServiceVerb.Restart => "再起動", _ => "設定の再読み込み" };
        await WorkAsync(r, what + "…", async () =>
        {
            if (!await ConfirmAsync(r, what, () => ActionGuard.Service(r.Status, verb, unit, DateTimeOffset.Now), verb == ServiceVerb.Stop)) return;
            Write($"{r.Name}: {what} を送った");
            var res = await _ssh.ActAsync(r.Entry, Ctl.Service(verb, unit), _closing.Token);
            if (!res.Ok) { Write($"❌ {r.Name}: {what} — {res.Text}"); await RefreshAsync(r); return; }

            // 送れたことと、動いていることは別。落ち着いてからもう一度見る
            await Task.Delay(2000, _closing.Token);
            var read = await RefreshAsync(r);
            var now = r.Status?.Service(unit);
            var good = read && now != null && now.IsActive == (verb != ServiceVerb.Stop);
            Write($"{(good ? "✅" : "❌")} {r.Name}: {what} — {(read ? "いまは「" + now?.StateText + "」" : "そのあとの状態を読めない: " + r.Error)}");
            foreach (var x in r.Sites.Where(x => !x.Ok && verb != ServiceVerb.Stop)) Write($"⚠ {r.Name}: {x.Url} — {x.Text}");
        });
    }

    private async void Reboot_Click(object s, RoutedEventArgs e)
    {
        if (Row is not { } r) return;
        await WorkAsync(r, "OS の再起動…", async () =>
        {
            if (!await ConfirmAsync(r, "OS の再起動", () => ActionGuard.Reboot(r.Status, DateTimeOffset.Now), true)) return;
            var before = r.Status!;
            var res = await _ssh.ActAsync(r.Entry, Ctl.Reboot, _closing.Token);
            if (!res.Ok) { Write($"❌ {r.Name}: OS の再起動 — {res.Text}"); return; }
            Write($"{r.Name}: OS の再起動を送った。戻るまで待つ（最長 10 分）");
            r.SetBusy("再起動中。戻るのを待っている…");
            var until = DateTime.Now.AddMinutes(10);
            while (DateTime.Now < until)
            {
                await Task.Delay(10000, _closing.Token);
                if (await RefreshAsync(r) && ActionGuard.IsBack(before, r.Status!))
                {
                    Write($"✅ {r.Name}: 再起動して戻った（起動 {r.Status!.BootTime:HH:mm:ss}）");
                    return;
                }
            }
            Write($"❌ {r.Name}: 10 分たっても元の状態に戻らない。{(r.Error != "" ? r.Error : "サーバーには繋がるので、サービスの状態を見てください")}");
        });
    }

    private async void Upgrade_Click(object s, RoutedEventArgs e)
    {
        if (Row is not { } r) return;
        var security = (string)((Button)s).Tag == "security";
        var what = security ? "セキュリティ更新" : "すべてのパッケージの更新";
        await WorkAsync(r, what + "…", async () =>
        {
            if (!await ConfirmAsync(r, what, () => ActionGuard.Upgrade(r.Status, r.Updates, security, DateTimeOffset.Now), false)) return;
            var last = r.Updates!.UpgradeStarted;
            var res = await _ssh.ActAsync(r.Entry, Ctl.Upgrade(security), _closing.Token);
            if (!res.Ok) { Write($"❌ {r.Name}: {what} — {res.Text}"); return; }
            Write($"{r.Name}: {what} を始めた。サーバーの中で動くので、この画面を閉じても止まらない");
            r.SetBusy(what + " の途中…");
            var until = DateTime.Now.AddHours(2);
            do await Task.Delay(10000, _closing.Token);
            while (DateTime.Now < until && (!await RefreshAsync(r) || r.Status!.UpgradeRunning));

            await ReadUpdatesAsync(r);
            var u = r.Updates!;
            if (u.UpgradeStarted == last || u.UpgradeFinished == null) Write($"❌ {r.Name}: {what} の結果を確かめられない。サーバーの /var/log/lamp-upgrade.log を見てください");
            else if (u.UpgradeExit != 0) Write($"❌ {r.Name}: {what} が失敗した（{u.UpgradeExit}）。「前回の更新の記録」を見てください");
            else Write($"✅ {r.Name}: {what} が終わった。" + (u.RebootRequired == true ? "OS の再起動が要る" : "OS の再起動は要らない"));
            foreach (var x in r.Services.Where(x => !x.IsActive && x.StartsAtBoot)) Write($"❌ {r.Name}: {x.Name} が動いていない（{x.StateText}）");
        });
    }

    // ─── 一覧 ───

    private void Servers_SelectionChanged(object s, SelectionChangedEventArgs e)
    {
        Detail.DataContext = Row;
        Detail.IsEnabled = Row != null;
        ShowWeb(true);
    }

    private bool Save()
    {
        try
        {
            _registry.Servers = _rows.Select(r => r.Entry).ToList();
            _registry.Save(_path);
            return true;
        }
        catch (Exception ex) { Write("❌ 一覧を保存できない: " + ex.Message); return false; }
    }

    private async void Add_Click(object s, RoutedEventArgs e) => await EditAsync(null);
    private async void Edit_Click(object s, RoutedEventArgs e) { if (Row is { Operating: false } r) await EditAsync(r); }

    private async Task EditAsync(ServerRow? old)
    {
        if (_loadFailed) { Write(_path + " を直してから起動し直してください"); return; }
        var entry = ServerEditWindow.Ask(this, old?.Entry, _rows.Where(r => r != old).Select(r => r.Name).ToList());
        if (entry == null) return;
        var row = new ServerRow(entry);
        if (old == null) _rows.Add(row); else _rows[_rows.IndexOf(old)] = row;
        Servers.SelectedItem = row;
        Save();
        _mayAsk = true;
        await RefreshAsync(row);
    }

    private void Remove_Click(object s, RoutedEventArgs e)
    {
        if (_loadFailed || Row is not { Operating: false } r) return;
        if (MessageBox.Show(this, $"{r.Name} を一覧から外しますか？（サーバーの中のものは変わりません。lamp-ops を消すには「設定ヘルプ」の削除用スクリプトを使います）", Title,
                MessageBoxButton.OKCancel, MessageBoxImage.Question, MessageBoxResult.Cancel) != MessageBoxResult.OK) return;
        _rows.Remove(r);
        Save();
    }

    private void Help_Click(object s, RoutedEventArgs e) =>
        new SetupHelpWindow(_registry.EffectiveKeyPath, _registry.EffectiveKnownHostsPath, Row?.Entry) { Owner = this }.Show();
}
