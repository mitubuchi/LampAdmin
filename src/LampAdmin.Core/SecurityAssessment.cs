namespace LampAdmin.Core;

public enum Level { Ok = 0, Info = 1, Warn = 2, Danger = 3 }

public record Finding(Level Level, string Topic, string Text, string Fix = "")
{
    public string Mark => Level switch { Level.Danger => "危険", Level.Warn => "注意", Level.Info => "参考", _ => "良好" };
}

/// <summary>セキュリティチェックの判定。直すことはしない（見つけて示すまで）</summary>
public static class SecurityAssessment
{
    private static readonly Dictionary<int, string> DataPorts = new()
    {
        [3306] = "MySQL / MariaDB", [33060] = "MySQL X", [6379] = "Redis", [11211] = "memcached", [9000] = "PHP-FPM", [27017] = "MongoDB", [5432] = "PostgreSQL",
    };

    /// <summary>phpMyAdmin のフォルダーか、付属の sql/ の中身なら、そのフォルダー。中に置かれたほかのもの（.env など）は null</summary>
    private static string? PhpMyAdminDir(string path)
    {
        var m = System.Text.RegularExpressions.Regex.Match(path, @"^(.*/phpmyadmin[^/]*)(/sql/[^/]+\.sql)?$", System.Text.RegularExpressions.RegexOptions.IgnoreCase);
        return m.Success ? m.Groups[1].Value : null;
    }
    private static bool IsInfoPage(string path) => Path.GetFileName(path).ToLowerInvariant() is "phpinfo.php" or "info.php";

    public static List<Finding> Evaluate(AuditReport a, UpdateReport? u, DateTimeOffset now)
    {
        var f = new List<Finding>();
        void Add(Level l, string topic, string text, string fix = "") => f.Add(new(l, topic, text, fix));

        // ── 版とサポート ──
        var today = now.Date;
        var os = a.Fact("os.name") ?? "OS";
        End("OS", os, SupportDates.OsEnd(a.Fact("os.id"), a.Fact("os.version")), Level.Danger, "新しい版の OS でサーバーを作り直して移す");
        if (a.Fact("php.version") is string php)
            End("PHP", "PHP " + php, SupportDates.PhpEnd(php), Level.Warn, "新しい PHP に上げる。OS の配布元が独自に修正を続けていることもあるので、配布元の期限も確かめる");
        if (SupportDates.MariaSeries(a.Fact("db.version")) is string maria)
            End("MariaDB", "MariaDB " + maria, SupportDates.MariaEnd(maria), Level.Warn, "バックアップを取ってから新しい系列に上げる。OS の配布元の期限も確かめる");

        void End(string topic, string name, DateTime? end, Level ended, string fix)
        {
            if (end == null) Add(Level.Info, topic, $"{name}: サポートの期限が分からない（表は {SupportDates.AsOf} 時点）");
            else if (end < today) Add(ended, topic, $"{name}: サポートは {end:yyyy-MM-dd} に終わっている", fix);
            else if (end < today.AddDays(180)) Add(Level.Warn, topic, $"{name}: サポートが {end:yyyy-MM-dd} に終わる", fix);
            else Add(Level.Ok, topic, $"{name}: サポートは {end:yyyy-MM-dd} まで");
        }

        // ── 更新 ──
        if (u == null) Add(Level.Info, "更新", "パッケージの状況をまだ読んでいない");
        else
        {
            if (!u.Refreshed) Add(Level.Warn, "更新", "パッケージの一覧を取り寄せられなかった。下の件数は古いことがある", "サーバーから外への通信を確かめる");
            if (u.SecurityCount > 0) Add(Level.Danger, "更新", $"セキュリティ更新が {u.SecurityCount} 件ある" + (u.CveCount > 0 ? $"（脆弱性 {u.CveCount} 件。「OS・脆弱性」のタブに一覧）" : ""), "「パッケージ」のタブから更新する");
            else if (u.Refreshed) Add(Level.Ok, "更新", "セキュリティ更新は無い" + (u.Pending.Count > 0 ? $"（ほかの更新は {u.Pending.Count} 件）" : ""));
            if (u.RebootRequired == true) Add(Level.Warn, "更新", "OS の再起動が要る（古いカーネルなどが動いたまま）", "都合のよい時間に OS を再起動する");
        }
        if (a.Fact("autoupdate") is string auto)
            Add(auto == "no" ? Level.Info : Level.Ok, "更新", auto == "no" ? "自動更新は入っていない" : "自動更新が有効（" + auto + "）");

        // ── SSH ──
        if (!a.Has("ssh.passwordauthentication")) Add(Level.Info, "SSH", "sshd の設定を読めなかった");
        else
        {
            var pw = a.Fact("ssh.passwordauthentication") == "yes";
            Add(pw ? Level.Danger : Level.Ok, "SSH", pw ? "パスワードでログインできる" : "パスワードでのログインは無効", pw ? "鍵で入れることを確かめてから、PasswordAuthentication no にする" : "");
            // sshd -T は without-password と prohibit-password のどちらでも返す
            var root = a.Fact("ssh.permitrootlogin");
            if (root == "yes") Add(Level.Danger, "SSH", "root で直接ログインできる", "PermitRootLogin no にする");
            else Add(Level.Ok, "SSH", root == "no" ? "root のログインは無効" : "root のログインは鍵だけ（" + root + "）");
            if (a.Fact("ssh.permitemptypasswords") == "yes") Add(Level.Danger, "SSH", "空のパスワードを許している", "PermitEmptyPasswords no にする");
        }

        // ── ユーザー ──
        if (a.Fact("user.uid0") is string uid0) Add(Level.Danger, "ユーザー", "root と同じ権限（UID 0）のユーザーがいる: " + uid0, "心当たりが無ければ、侵入を疑って調べる");
        if (a.Fact("user.empty") is string empty) Add(Level.Danger, "ユーザー", "パスワードが空のユーザーがいる: " + empty, "sudo passwd -l <ユーザー> で止める");
        if (a.Fact("shadow.mode") is string mode && mode[^1] != '0') Add(Level.Danger, "ユーザー", "/etc/shadow を誰でも触れる（" + mode + "）", "権限を元に戻す");

        // ── 待ち受け ──
        var open = a.Listens.Where(l => !l.IsLoopback).ToList();
        foreach (var g in open.Where(l => DataPorts.ContainsKey(l.Port)).GroupBy(l => l.Port))
            Add(Level.Danger, "ポート", $"{DataPorts[g.Key]}（{g.Key}）が外向きに待ち受けている: {string.Join(", ", g.Select(x => x.Address).Distinct())}",
                "同じサーバーの中でしか使わないなら 127.0.0.1 だけにする（MariaDB は bind-address）。別のサーバーから使うなら、セキュリティグループで相手を絞る");
        var others = open.Where(l => !DataPorts.ContainsKey(l.Port) && l.Port is not (22 or 80 or 443)).GroupBy(l => l.Port).OrderBy(g => g.Key).ToList();
        if (others.Count > 0)
            Add(Level.Info, "ポート", "ほかに待ち受けているポート: " + string.Join(", ", others.Select(g => g.Key + (g.First().Process is { Length: > 0 } p ? "（" + p + "）" : ""))),
                "要らないものは止める。外から届くかどうかはセキュリティグループで決まる");
        if (a.Listens.Count > 0 && !open.Any(l => DataPorts.ContainsKey(l.Port))) Add(Level.Ok, "ポート", "DB などは外向きに待ち受けていない");

        // ── EC2 ──
        if (a.Fact("ec2.imds") == "v1")
            Add(Level.Warn, "EC2", "インスタンスメタデータがトークン無しで読める（IMDSv1）", "Web アプリの穴から IAM の鍵を盗まれる口になる。AWS のコンソールで IMDSv2 を「必須」にする");
        else if (a.Fact("ec2.imds") == "v2") Add(Level.Ok, "EC2", "インスタンスメタデータは IMDSv2 が必須");

        // ── Apache ──
        if (a.Fact("apache.server") is string sv)
        {
            var leaks = sv.Any(char.IsDigit) || sv.Contains('(');
            Add(leaks ? Level.Info : Level.Ok, "Apache", leaks ? "応答に版や OS が出ている: " + sv : "応答に版は出ていない", leaks ? "ServerTokens Prod と ServerSignature Off" : "");
        }
        if (a.Fact("apache.trace") == "200") Add(Level.Info, "Apache", "TRACE が有効", "TraceEnable Off");
        if (a.Fact("apache.indexes") == "on") Add(Level.Warn, "Apache", "設定のどこかで Options Indexes が有効（index の無いフォルダーは中身の一覧が見える）", "公開するフォルダーでは Options -Indexes にする");
        // phpMyAdmin に付いてくる SQL は誰でも手に入るもので、秘密ではない。問題は管理画面が公開フォルダーにあること
        var pma = a.Exposed.Select(PhpMyAdminDir).OfType<string>().Distinct().ToList();
        var info = a.Exposed.Where(IsInfoPage).ToList();
        var secret = a.Exposed.Where(x => PhpMyAdminDir(x) == null && !IsInfoPage(x)).ToList();
        if (pma.Count > 0)
            Add(Level.Warn, "公開フォルダー", "DB の管理画面（phpMyAdmin）が公開フォルダーにある: " + string.Join(", ", pma), "DB に入る口として狙われる。使わないなら消す。使うなら Require local で外から閉じ、SSH の転送で開く");
        if (info.Count > 0)
            Add(Level.Warn, "公開フォルダー", "PHP の設定を表示するページがありそう: " + string.Join(", ", info), "確かめ終わったら消す。パスや版、環境変数が見える");
        if (secret.Count > 0)
            Add(Level.Danger, "公開フォルダー", $"公開フォルダーに置くべきでないファイルが {secret.Count} 件ある: " + string.Join(", ", secret.Take(8)) + (secret.Count > 8 ? " …" : ""),
                "公開フォルダーの外へ移す。Apache の設定で外から見えなくしてあっても、移すほうが確か。.env や SQL が見えていたなら、中のパスワードも替える");
        else if (a.Has("apache.server")) Add(Level.Ok, "公開フォルダー", "ほかに、秘密の入りやすいファイルは見つからない（4 階層まで）");
        foreach (var (dir, n) in a.Writable.Where(w => w.Value > 0))
            Add(Level.Warn, "公開フォルダー", $"{dir} に、誰でも書き込めるファイルやフォルダーが {n} 件ある", "777 / 666 をやめ、Apache のユーザーにだけ必要な所を許す");
        foreach (var c in a.Certs)
        {
            if (c.Expires is not { } e) Add(Level.Warn, "証明書", c.Path + ": 読めない");
            else
            {
                var days = (int)Math.Floor((e - now).TotalDays);
                if (days < 0) Add(Level.Danger, "証明書", $"{c.Path}: {e:yyyy-MM-dd} に切れている", "証明書を更新して Apache を再読み込みする");
                else if (days < 21) Add(Level.Warn, "証明書", $"{c.Path}: あと {days} 日で切れる", "自動更新（certbot など）が動いているか確かめる");
                else Add(Level.Ok, "証明書", $"{c.Path}: あと {days} 日");
            }
        }

        // ── PHP ──
        if (a.Fact("php.display_errors") == "on") Add(Level.Warn, "PHP", "display_errors が有効（エラーの画面にパスや SQL が出る）", "本番では display_errors = Off にし、log_errors で記録する");
        if (a.Fact("php.allow_url_include") == "on") Add(Level.Danger, "PHP", "allow_url_include が有効（外のコードを読み込める）", "allow_url_include = Off");
        if (a.Fact("php.expose_php") == "on") Add(Level.Info, "PHP", "expose_php が有効（応答に PHP の版が出る）", "expose_php = Off");

        // ── DB ──
        if (a.Fact("db.audit") == "denied") Add(Level.Info, "DB", "DB の中のユーザーは確かめていない（root にパスワードがあり、このツールは DB のパスワードを持たない）", "サーバーで mariadb-secure-installation（mysql_secure_installation）を一度実行する");
        else if (a.Fact("db.audit") == "ok")
        {
            var bad = f.Count;
            if (Count("db.anonymous") > 0) Add(Level.Danger, "DB", "名前の無い（匿名の）ユーザーがいる", "mariadb-secure-installation で消す");
            if (Count("db.emptypw") > 0) Add(Level.Danger, "DB", $"パスワードの無いユーザーが {Count("db.emptypw")} 件ある", "パスワードを付けるか消す");
            if (Count("db.rootremote") > 0) Add(Level.Danger, "DB", "root が外から繋げる形で登録されている", "root は localhost だけにする");
            if (Count("db.test") > 0) Add(Level.Info, "DB", "test データベースが残っている", "使っていなければ消す");
            var unread = new[] { "db.anonymous", "db.emptypw", "db.rootremote" }.Any(k => a.Fact(k) == null);
            if (unread) Add(Level.Info, "DB", "DB のユーザーの一部を読めなかった");
            else if (f.Count == bad) Add(Level.Ok, "DB", "匿名・パスワード無し・外からの root は無い");
        }
        int Count(string k) => int.TryParse(a.Fact(k), out var n) ? n : 0;

        if (a.Fact("selinux") is string se) Add(se == "Enforcing" ? Level.Ok : Level.Info, "SELinux", "SELinux: " + se);

        return f.OrderByDescending(x => x.Level).ToList();   // 同じ段では上の順のまま
    }
}
