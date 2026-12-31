using System.Text;
using LampAdmin.Core;
using Xunit;

public class CoreTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 28, 12, 0, 0, TimeSpan.FromHours(9));

    private static ServerStatus Status(string extra = "", string apache = "active", string dbBoot = "enabled")
    {
        var s = ServerStatus.Parse("format\tlamp-ctl/1\nhost\tweb1\nboot\t1798000000\nmem\t42\ndisk\t/\t40\n" +
            $"svc\thttpd\t{apache}\trunning\tenabled\nsvc\tmariadb\tactive\trunning\t{dbBoot}\nsvc\tphp-fpm\tactive\trunning\tenabled\nsvc\tsshd\tactive\trunning\tenabled\nupgrade.running\tno\n" + extra);
        s.ReceivedAt = Now;
        return s;
    }

    [Fact]
    public void 状態を読む()
    {
        var s = Status("php.version\t-\nnew.item\tx\n");
        Assert.Equal(42, s.MemoryPercent);
        Assert.Equal("", s.PhpVersion);
        Assert.Equal(["httpd", "mariadb", "php-fpm"], s.Services.Select(x => x.Name));   // sshd は載せない
        Assert.Throws<FormatException>(() => ServerStatus.Parse("format\tother/1\n"));
        Assert.Throws<CtlDeniedException>(() => ServerStatus.Parse("denied\n"));
    }

    [Theory]
    [InlineData("sshd")] [InlineData("httpd; id")] [InlineData("httpd\n")] [InlineData("")] [InlineData("../httpd")]
    public void 決めたサービス以外の命令は作れない(string unit) =>
        Assert.Throws<ArgumentException>(() => Ctl.Service(ServiceVerb.Restart, unit));

    [Fact]
    public void 命令()
    {
        Assert.Equal("restart php8.3-fpm", Ctl.Service(ServiceVerb.Restart, "php8.3-fpm"));
        Assert.Throws<ArgumentException>(() => Ctl.Service(ServiceVerb.Reload, "mariadb"));
        Assert.Equal("configtest", ActionResult.Parse("result\tconfigtest\tline 3\n", "x").Code);
        Assert.Throws<CtlDeniedException>(() => ActionResult.Parse("denied\n", "x"));
        Assert.Throws<FormatException>(() => ActionResult.Parse("", "x"));
    }

    [Fact]
    public void 操作の判定()
    {
        Assert.False(ActionGuard.Service(null, ServiceVerb.Restart, "httpd", Now).Allowed);
        Assert.False(ActionGuard.Service(Status(), ServiceVerb.Restart, "httpd", Now.AddMinutes(3)).Allowed);
        Assert.True(ActionGuard.Service(Status(), ServiceVerb.Restart, "httpd", Now).Allowed);
        Assert.False(ActionGuard.Service(Status(), ServiceVerb.Start, "httpd", Now).Allowed);
        Assert.False(ActionGuard.Service(Status(apache: "inactive"), ServiceVerb.Stop, "httpd", Now).Allowed);
        Assert.False(ActionGuard.Service(Status(), ServiceVerb.Restart, "sshd", Now).Allowed);
        Assert.False(ActionGuard.Service(Status("upgrade.running\tyes\n"), ServiceVerb.Stop, "httpd", Now).Allowed);
        var bad = Status("conf\thttpd\tng\tline 3\n");
        Assert.False(ActionGuard.Service(bad, ServiceVerb.Restart, "httpd", Now).Allowed);
        Assert.True(ActionGuard.Service(bad, ServiceVerb.Stop, "httpd", Now).Allowed);
        Assert.True(ActionGuard.Service(bad, ServiceVerb.Restart, "mariadb", Now).Allowed);
        Assert.False(ActionGuard.Reboot(bad, Now).Allowed);
        Assert.Contains(ActionGuard.Reboot(Status(dbBoot: "disabled"), Now).Warnings, w => w.Contains("mariadb"));
        Assert.Single(ActionGuard.Reboot(Status(), Now).Warnings);
    }

    [Fact]
    public void 再起動から戻ったか()
    {
        var before = Status();
        Assert.False(ActionGuard.IsBack(before, Status("boot\t1798000001\n")));
        Assert.True(ActionGuard.IsBack(before, Status("boot\t1798000100\n")));
        Assert.False(ActionGuard.IsBack(before, Status("boot\t1798000100\n", apache: "activating")));
    }

    private const string Upd = "format\tlamp-ctl-updates/1\nrefresh\tok\nupg\tvim\t1\t2\t-\nupg\topenssl\t1\t2\tsecurity\nupglog\ta\tb\n";

    [Fact]
    public void 更新()
    {
        var u = UpdateReport.Parse(Upd);
        Assert.Equal("openssl", u.Pending[0].Name);
        Assert.Equal(1, u.SecurityCount);
        Assert.Equal("a\tb", u.Log[0]);
        Assert.True(ActionGuard.Upgrade(Status(), u, true, Now).Allowed);
        Assert.False(ActionGuard.Upgrade(Status(), null, true, Now).Allowed);
        Assert.False(ActionGuard.Upgrade(Status("disk\t/\t95\n").Also(s => s.Disks.RemoveAt(0)), u, false, Now).Allowed);
        Assert.False(ActionGuard.Upgrade(Status(), UpdateReport.Parse("format\tlamp-ctl-updates/1\nrefresh\tok\n"), false, Now).Allowed);
    }

    private const string Al = "format\tlamp-ctl-updates/1\nrefresh\tok\npkg.manager\tdnf\nreboot.required\tno\nkernel.running\t6.18.60-1.amzn2023.x86_64\nkernel.pkg\tkernel6.18\t6.18.60-1.amzn2023\nrelease.current\t2023.12.20261127\nadv.list\tok\n";
    private const string Same = "kernel.newest\t6.18.60-1.amzn2023.x86_64\n";
    private static readonly List<KernelBranch> Up = KernelReleases.Parse("""
        {"releases":[{"moniker":"mainline","version":"6.18-rc3","iseol":false,"released":{"timestamp":1798000000}},
        {"moniker":"longterm","version":"6.18.63","iseol":false,"released":{"timestamp":1798000000}},{"moniker":"stable","version":"6.17.13","iseol":true,"released":{"timestamp":1790000000}}]}
        """);
    private static OsAssessment Os(string s, List<KernelBranch>? up = null) => OsAssessment.Evaluate(UpdateReport.Parse(s), up ?? Up, "");
    private static Level At(OsAssessment a, string topic) => a.Findings.First(f => f.Topic == topic).Level;

    [Fact]
    public void OSが最新か()
    {
        var a = Os(Al + Same);
        Assert.Equal("最新（上流 +3）", a.KernelText);
        foreach (var t in new[] { "カーネル", "OS のリリース", "脆弱性", "パッケージ", "再起動" }) Assert.Equal(Level.Ok, At(a, t));
        Assert.Equal(Level.Info, At(a, "カーネル（上流）"));

        a = Os(Al + "kernel.newest\t6.18.62-9.amzn2023.x86_64\n");
        Assert.Equal("再起動待ち", a.KernelText); Assert.Equal(Level.Warn, At(a, "カーネル"));
        a = Os(Al + Same + "upg\tkernel6.18\t6.18.60-1\t6.18.62-9\tsecurity\nupg\tsystem-release\t2023.12.20261127\t2023.12.20261215\t-\n");
        Assert.Equal("更新あり", a.KernelText); Assert.Equal(Level.Danger, At(a, "カーネル")); Assert.Equal(Level.Warn, At(a, "OS のリリース"));

        Assert.Equal(Level.Warn, At(Os((Al + Same).Replace("6.18.60", "6.17.13")), "カーネル（上流）"));    // 保守の終わった系列
        Assert.Equal(Level.Warn, At(Os((Al + Same).Replace("6.18.60", "4.14.355")), "カーネル（上流）"));   // 載っていない系列
        Assert.Null(KernelReleases.Upstream("6.8.0-1021-aws"));
        Assert.Equal(new Version(6, 12, 48), KernelReleases.Upstream("6.12.48+deb13-cloud-amd64"));
        Assert.Throws<FormatException>(() => KernelReleases.Parse("{\"releases\":[]}"));
    }

    [Fact]
    public void 分からないことを最新と言わない()
    {
        var a = Os((Al + Same).Replace("refresh\tok", "refresh\tng").Replace("adv.list\tok", "adv.list\tng").Replace("required\tno", "required\t-"));
        Assert.Equal("未確認", a.KernelText);
        Assert.DoesNotContain(a.Findings, f => f.Level == Level.Ok);
        a = OsAssessment.Evaluate(UpdateReport.Parse("format\tlamp-ctl-updates/1\nrefresh\tok\npkg.manager\tdnf\n"), null, "x");      // 古い道具
        Assert.Equal("未確認", a.KernelText);
        Assert.Contains(a.Findings, f => f.Topic == "脆弱性" && f.Level == Level.Info && f.Text.Contains("道具が古い"));
        Assert.Equal(Level.Info, At(OsAssessment.Evaluate(UpdateReport.Parse(Al + Same), null, "x"), "カーネル（上流）"));
    }

    [Fact]
    public void 脆弱性の一覧()
    {
        var u = UpdateReport.Parse(Al + Same + "adv\tALAS-2\tlow\tvim\tCVE-2026-1111\nadv\tALAS-1\timportant\thttpd mod_ssl\tCVE-2026-1111 CVE-2026-2222 http://x/\nadv\tALAS-3\tunknown\tfoo\t-\n");
        Assert.Equal(2, u.CveCount);
        Assert.Equal(["CVE-2026-1111", "CVE-2026-2222", "CVE-2026-1111", ""], u.CveRows.Select(r => r.Cve));      // 重いものが先
        Assert.Equal(Level.Danger, u.CveRows[0].Level);
        Assert.Contains("2 件（勧告 3 件。いちばん重いものは「重要」）", OsAssessment.Evaluate(u, Up, "").Findings.First(f => f.Topic == "脆弱性").Text);
    }

    private static List<Finding> Eval(string facts, string? upd = null) =>
        SecurityAssessment.Evaluate(AuditReport.Parse("format\tlamp-ctl-audit/1\n" + facts), upd == null ? null : UpdateReport.Parse(upd), Now);

    [Fact]
    public void 悪い設定を見つける()
    {
        var f = Eval("os.id\tamzn\nos.version\t2\nos.name\tAmazon Linux 2\nphp.version\t7.4.33\ndb.version\tmysqld  Ver 5.5.68-MariaDB for Linux\n" +
            "ssh.passwordauthentication\tyes\nssh.permitrootlogin\tyes\nlisten\t0.0.0.0\t3306\tmysqld\nlisten\t*\t80\thttpd\nec2.imds\tv1\n" +
            "exposed\t/var/www/html/.env\nwritable\t/var/www/html\t3\ncert\t/a.crt\t1798000000\ndb.audit\tok\ndb.anonymous\t2\ndb.emptypw\t1\ndb.rootremote\t0\nphp.display_errors\ton\n", Upd);
        string[] danger = ["OS", "更新", "SSH", "ポート", "公開フォルダー", "証明書", "DB"];
        foreach (var t in danger) Assert.Contains(f, x => x.Topic == t && x.Level == Level.Danger);
        Assert.Contains(f, x => x.Topic == "PHP" && x.Text.Contains("2022-11-28"));
        Assert.Contains(f, x => x.Topic == "MariaDB" && x.Level == Level.Warn);
        Assert.Contains(f, x => x.Topic == "EC2" && x.Level == Level.Warn);
        Assert.Equal(f.Select(x => x.Level).OrderByDescending(x => x), f.Select(x => x.Level));
    }

    [Fact]
    public void 良い設定に危険を出さない()
    {
        var f = Eval("os.id\tamzn\nos.version\t2023\nos.name\tAL2023\nphp.version\t8.4.1\nssh.passwordauthentication\tno\nssh.permitrootlogin\twithout-password\nshadow.mode\t0\n" +
            "listen\t127.0.0.1\t3306\tmariadbd\nlisten\t[::1]\t9000\tphp\nlisten\t127.0.0.53%lo\t53\tx\nlisten\t*\t443\thttpd\nec2.imds\tv2\napache.server\tApache\n" +
            "db.audit\tok\ndb.anonymous\t0\ndb.emptypw\t0\ndb.rootremote\t0\ncert\t/a.crt\t1808000000\n", "format\tlamp-ctl-updates/1\nrefresh\tok\n");
        Assert.DoesNotContain(f, x => x.Level >= Level.Warn);
        Assert.Contains(f, x => x.Topic == "DB" && x.Level == Level.Ok);
    }

    [Fact]
    public void 読めなかったことを良好と言わない()
    {
        var f = Eval("os.id\tamzn\nos.version\t2027\ndb.audit\tdenied\n", "format\tlamp-ctl-updates/1\nrefresh\tng\n");
        Assert.DoesNotContain(f, x => x.Level == Level.Ok);
        var g = Eval("db.audit\tok\ndb.anonymous\t-\n");
        Assert.DoesNotContain(g, x => x.Topic == "DB" && x.Level == Level.Ok);
    }

    [Fact]
    public void phpMyAdminの付属SQLを秘密と数えない()
    {
        // 2026-12-28 に実機で出た組み合わせ
        var f = Eval("apache.server\tApache\nexposed\t/var/www/html/phpinfo.php\nexposed\t/var/www/html/phpMyAdmin/sql/create_tables.sql\nexposed\t/var/www/html/phpMyAdmin/sql/upgrade_tables_4_7_0+.sql\n");
        Assert.DoesNotContain(f, x => x.Level == Level.Danger);
        Assert.Contains(f, x => x.Level == Level.Warn && x.Text.EndsWith(": /var/www/html/phpMyAdmin"));
        Assert.Contains(f, x => x.Level == Level.Warn && x.Text.Contains("phpinfo.php"));
        Assert.Contains(Eval("exposed\t/w/phpMyAdmin/.env\n"), x => x.Level == Level.Danger);
        Assert.Contains(Eval("exposed\t/w/backup.sql\n"), x => x.Level == Level.Danger);
    }

    private const string Web = "format\tlamp-ctl-weblog/1\nweb.from\t1798556400\nweb.to\t1798642800\nweb.older\tyes\nweb.file\t/a\tok\nweb.done\tok\nweb.lines\t100\nweb.unparsed\t0\nweb.oldest\t1798556399\nweb.hits\t3\nweb.success\t1\nkind\tsecret\t2\n" +
        "ev\t1798599600\t192.0.2.1\tsecret\tGET\t404\t10\t-\t/.git/HEAD\t=cmd|' /C calc'!A0\nev\t1798599601\t192.0.2.1\tsecret\tGET\t200\t10\tshop\t/.env?a=\"x\",1\tMozilla\nev\t1798599602\t192.0.2.2\txss\tGET\t200\t-\t-\t/p\t-\nip\t192.0.2.1\t40\t31\t12\t2\t1798599600\t1798599601\n";

    [Fact]
    public void アクセスログ()
    {
        var w = WebLogReport.Parse(Web);
        Assert.Equal([Level.Info, Level.Danger, Level.Warn], w.Events.Select(e => e.Level));      // 新しい順
        Assert.Empty(w.Notes);
        Assert.Contains("1 件（先に確かめる）", w.Summary);
        Assert.Equal("怪しい要求 2・ログインの繰り返し 12・404 が 31", w.Ips[0].Reason);
        var csv = WebLogReport.EventsCsv(w.Events);
        Assert.Contains("\"'=cmd|' /C calc'!A0\"", csv);       // Excel の式にしない
        Assert.Contains("\"/.env?a=\"\"x\"\",1\"", csv);
        Assert.Equal(4, csv.Split("\r\n", StringSplitOptions.RemoveEmptyEntries).Length);

        Assert.Equal("weblog 1798556400 1798642800", Ctl.WebLog(w.From, w.To));
        Assert.Throws<ArgumentException>(() => Ctl.WebLog(w.To, w.From));
        Assert.Throws<CtlDeniedException>(() => WebLogReport.Parse("denied\n"));
    }

    [Fact]
    public void ログの不足を黙っていない()
    {
        string Note(string a, string b) => string.Join("/", WebLogReport.Parse(Web.Replace(a, b)).Notes);
        Assert.Contains("見つからない", Note("web.file\t/a\tok\n", ""));
        Assert.Contains("からしか残っていない", string.Join("/", WebLogReport.Parse(Web.Replace("older\tyes", "older\tno").Replace("oldest\t1798556399", "oldest\t1798599600")).Notes));
        Assert.Contains("読めなかったログ: /a", Note("/a\tok", "/a\tng"));
        Assert.Contains("書式が違って", Note("unparsed\t0", "unparsed\t50"));
        Assert.Contains("3 件まで", Note("hits\t3", "hits\t9000"));
        Assert.Contains("時間内に終わらなかった", WebLogReport.Parse(Web.Replace("done\tok", "done\ttimeout")).Summary);
    }

    [Fact]
    public void 設定の保存()
    {
        var dir = Directory.CreateTempSubdirectory().FullName;
        var p = Path.Combine(dir, "a", "servers.json");
        new ServerRegistry { Servers = { new() { Name = "本番", Host = "web1.example.com", Urls = { "https://example.com/" } } } }.Save(p);
        Assert.NotEqual(0xEF, File.ReadAllBytes(p)[0]);
        Assert.Contains("本番", File.ReadAllText(p));
        Assert.Equal("本番", ServerRegistry.Load(p).Servers[0].Name);
        Assert.NotNull(new ServerEntry { Name = "a", Host = "-oProxyCommand=x" }.Validate());
        Assert.NotNull(new ServerEntry { Name = "a", Host = "h", Urls = { "file:///c" } }.Validate());
        Directory.Delete(dir, true);
    }

    [Fact]
    public void 初めてのホスト鍵だけを覚える()
    {
        var dir = Directory.CreateTempSubdirectory().FullName;
        var p = Path.Combine(dir, "ssh", "known_hosts");
        byte[] key = [1, 2, 3, 4], other = [5, 6, 7, 8];
        HostKeyRejectedException Ex(HostKeyVerdict v, bool first) => new("Web1", v, "ssh-ed25519", "x", key, first);

        Assert.Throws<InvalidOperationException>(() => SshConnector.Remember(p, "Web1", 22, Ex(HostKeyVerdict.Mismatch, true)));
        Assert.Throws<InvalidOperationException>(() => SshConnector.Remember(p, "Web1", 22, Ex(HostKeyVerdict.Unknown, false)));
        Assert.False(File.Exists(p));

        SshConnector.Remember(p, "Web1", 22, Ex(HostKeyVerdict.Unknown, true));
        File.WriteAllText(p, File.ReadAllText(p).TrimEnd());     // 最後に改行の無いファイルにも足せる
        SshConnector.Remember(p, "Web1", 2222, Ex(HostKeyVerdict.Unknown, true));
        var k = KnownHosts.Load(p);
        Assert.Equal(HostKeyVerdict.Trusted, k.Verify("web1", 22, "ssh-ed25519", key));
        Assert.Equal(HostKeyVerdict.Trusted, k.Verify("web1", 2222, "ssh-ed25519", key));
        Assert.Equal(HostKeyVerdict.Mismatch, k.Verify("web1", 22, "ssh-ed25519", other));
        Directory.Delete(dir, true);
    }

    [Fact]
    public void 導入の実行()
    {
        Assert.True(SetupRunner.IsAdminName("ec2-user"));
        foreach (var bad in new[] { "", "ec2-user\n", "a b", "-x", "a@b", "$(id)" }) Assert.False(SetupRunner.IsAdminName(bad));
        // 送る中身は標準入力で渡し、命令の文字列には入れない
        var c = SetupRunner.Command("echo hello\n");
        Assert.DoesNotContain("hello", c);
        Assert.True(c.IndexOf("sha256sum", StringComparison.Ordinal) < c.IndexOf("sudo", StringComparison.Ordinal));
    }

    [Fact]
    public void 導入スクリプト()
    {
        var blob = new byte[4 + 11 + 4 + 32]; blob[3] = 11; Encoding.ASCII.GetBytes("ssh-ed25519").CopyTo(blob, 4); blob[18] = 32;
        var key = SshPublicKey.Parse("ssh-ed25519 " + Convert.ToBase64String(blob) + " lamp-admin");
        var s = SetupScript.Build(key);
        Assert.DoesNotContain('\r', s);
        Assert.Contains("command=\"/usr/local/bin/lamp-ctl\",restrict ssh-ed25519 ", s);
        Assert.Throws<FormatException>(() => SshPublicKey.Parse("ssh-ed25519 AAAA'; id"));
        // tests/linux/run.sh が続けて使う
        var dir = Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "..", "artifacts");
        Directory.CreateDirectory(dir);
        File.WriteAllText(Path.Combine(dir, "test-setup.sh"), s);
        File.WriteAllText(Path.Combine(dir, "test-remove.sh"), SetupScript.BuildRemoval());
    }
}

internal static class Ext
{
    public static T Also<T>(this T x, Action<T> a) { a(x); return x; }
}
