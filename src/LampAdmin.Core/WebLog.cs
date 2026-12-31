using System.Net;
using System.Text;

namespace LampAdmin.Core;

/// <summary>怪しいアクセス 1 件。URL の中の秘密らしい値は、サーバーが伏せてから返す</summary>
public record WebEvent(DateTimeOffset Time, string Ip, string Kind, string Method, int Status, string Bytes, string Site, string Url, string Agent)
{
    public string KindText => WebLogReport.KindName(Kind);
    public string TimeText => Time.ToString("yyyy-MM-dd HH:mm:ss");
    public bool Succeeded => Status is >= 200 and < 300;
    /// <summary>攻撃らしい要求に成功を返したものだけを「危険」にする。侵入の証拠ではなく、先に確かめる印</summary>
    public Level Level => Kind is "cmd" or "sqli" or "traversal" or "shell" or "secret"
        ? Succeeded ? Level.Danger : Level.Warn : Level.Info;
    public string Mark => Level switch { Level.Danger => "要確認", Level.Warn => "攻撃", _ => "参考" };
}

public record WebIp(string Ip, int Total, int NotFound, int Logins, int Suspicious, DateTimeOffset First, DateTimeOffset Last)
{
    public string Period => $"{First:MM-dd HH:mm} 〜 {Last:MM-dd HH:mm}";
    public string Reason => string.Join("・", new[]
    {
        Suspicious > 0 ? $"怪しい要求 {Suspicious}" : "",
        Logins >= 10 ? $"ログインの繰り返し {Logins}" : "",
        NotFound >= 30 ? $"404 が {NotFound}" : "",
        Total >= 2000 ? "アクセスが多い" : ""
    }.Where(x => x != ""));
}

public class WebLogReport
{
    private static readonly (string Id, string Name)[] Kinds =
    [
        ("cmd", "コマンドの実行"), ("sqli", "SQL インジェクション"), ("traversal", "ファイルの盗み見"), ("shell", "不正プログラム探し"), ("secret", "秘密のファイル探し"),
        ("xss", "スクリプトの埋め込み"), ("admin", "管理画面探し"), ("scanner", "攻撃・調査ツール"), ("bad", "不正な要求")
    ];
    public static string KindName(string id) => Kinds.FirstOrDefault(k => k.Id == id).Name ?? id;

    public DateTimeOffset From { get; private set; }
    public DateTimeOffset To { get; private set; }
    /// <summary>期間の中で読んだ行</summary>
    public int Lines { get; private set; }
    public int Unparsed { get; private set; }
    public int Hits { get; private set; }
    public int Success { get; private set; }
    public DateTimeOffset? Oldest { get; private set; }
    public bool HasOlder { get; private set; }
    /// <summary>ok / timeout / ng</summary>
    public string Done { get; private set; } = "";
    public List<(string Path, bool Ok)> Files { get; } = new();
    public List<(string Kind, int Count)> Counts { get; } = new();
    public List<WebEvent> Events { get; } = new();
    public List<WebIp> Ips { get; } = new();

    public static WebLogReport Parse(string output)
    {
        var r = new WebLogReport();
        foreach (var l in Ctl.Lines(output, "weblog", "lamp-ctl-weblog/1"))
            switch (l[0])
            {
                case "web.from": r.From = Ctl.Time(l[1]) ?? default; break;
                case "web.to": r.To = Ctl.Time(l[1]) ?? default; break;
                case "web.older": r.HasOlder = l[1] == "yes"; break;
                case "web.oldest": r.Oldest = Ctl.Time(l[1]); break;
                case "web.lines": r.Lines = Ctl.Int(l[1]) ?? 0; break;
                case "web.unparsed": r.Unparsed = Ctl.Int(l[1]) ?? 0; break;
                case "web.hits": r.Hits = Ctl.Int(l[1]) ?? 0; break;
                case "web.success": r.Success = Ctl.Int(l[1]) ?? 0; break;
                case "web.done": r.Done = l[1]; break;
                case "web.file" when l.Length >= 3: r.Files.Add((l[1], l[2] == "ok")); break;
                case "kind" when l.Length >= 3: r.Counts.Add((l[1], Ctl.Int(l[2]) ?? 0)); break;
                case "ip" when l.Length >= 8 && Ctl.Time(l[6]) is { } a && Ctl.Time(l[7]) is { } b:
                    r.Ips.Add(new(l[1], Ctl.Int(l[2]) ?? 0, Ctl.Int(l[3]) ?? 0, Ctl.Int(l[4]) ?? 0, Ctl.Int(l[5]) ?? 0, a, b)); break;
                case "ev" when l.Length >= 10 && Ctl.Time(l[1]) is { } t:
                    r.Events.Add(new(t, l[2], l[3], l[4], Ctl.Int(l[5]) ?? 0, l[6], l[7], l[8], l[9])); break;
            }
        r.Counts.Sort((a, b) => b.Count - a.Count);
        r.Events.Sort((a, b) => b.Time.CompareTo(a.Time));
        return r;
    }

    public string Summary
    {
        get
        {
            var period = $"{From:yyyy-MM-dd HH:mm} 〜 {To:yyyy-MM-dd HH:mm}";
            if (Done == "timeout") return period + ": ⚠ 時間内に終わらなかった。期間を短くして、もう一度調べてください";
            if (Done != "ok") return period + ": ⚠ ログを調べられなかった";
            return $"{period}: アクセス {Lines:N0} 件のうち、怪しいもの {Hits:N0} 件" + (Success > 0 ? $"　🔴 成功（2xx）を返した攻撃らしいもの {Success:N0} 件（先に確かめる）" : "") +
                   (Counts.Count == 0 ? "" : "\n" + string.Join("・", Counts.Select(c => $"{KindName(c.Kind)} {c.Count:N0}")));
        }
    }

    /// <summary>「何も無かった」と取り違えないための断り</summary>
    public List<string> Notes
    {
        get
        {
            var n = new List<string>();
            if (Done != "ok") return n;
            if (Files.Count == 0) n.Add("期間に当たるアクセスログが見つからない。安全という意味ではない");
            else if (Lines == 0) n.Add("期間の中のアクセスが 1 件も無い");
            if (!HasOlder && Oldest is { } o && o > From.AddHours(1)) n.Add($"ログは {o:yyyy-MM-dd HH:mm} からしか残っていない");
            if (Files.Any(f => !f.Ok)) n.Add("読めなかったログ: " + string.Join("、", Files.Where(f => !f.Ok).Select(f => f.Path)));
            if (Unparsed > 0 && Unparsed >= (Lines + Unparsed) / 20) n.Add($"書式が違って読めない行が {Unparsed:N0} 行ある");
            if (Hits > Events.Count) n.Add($"多いので、一覧は {Events.Count:N0} 件まで（成功を返したものを優先）");
            if (Events.Count >= 5 && Events.All(e => IsPrivate(e.Ip))) n.Add("IP がどれも内部のもの。ロードバランサーなどの IP で、本当のアクセス元ではないかもしれない");
            return n;
        }
    }

    private static bool IsPrivate(string ip) => IPAddress.TryParse(ip, out var a) && a.GetAddressBytes() is { Length: 4 } b
        && (b[0] == 10 || b[0] == 172 && b[1] is >= 16 and < 32 || b[0] == 192 && b[1] == 168 || b[0] == 100 && b[1] is >= 64 and < 128);

    // ── 保存 ──

    public static string EventsCsv(IEnumerable<WebEvent> l) => Csv(["日時", "判定", "種類", "IP", "メソッド", "URL", "応答", "バイト", "サイト", "ブラウザー"],
        l.Select(e => new[] { e.TimeText, e.Mark, e.KindText, e.Ip, e.Method, e.Url, e.Status.ToString(), e.Bytes, e.Site, e.Agent }));

    public static string IpsCsv(IEnumerable<WebIp> l) => Csv(["IP", "理由", "アクセス", "404", "ログイン", "怪しい要求", "最初", "最後"],
        l.Select(i => new[] { i.Ip, i.Reason, i.Total.ToString(), i.NotFound.ToString(), i.Logins.ToString(), i.Suspicious.ToString(), i.First.ToString("yyyy-MM-dd HH:mm:ss"), i.Last.ToString("yyyy-MM-dd HH:mm:ss") }));

    private static string Csv(string[] head, IEnumerable<string[]> rows)
    {
        var sb = new StringBuilder();
        foreach (var r in rows.Prepend(head)) sb.Append(string.Join(",", r.Select(Cell))).Append("\r\n");
        return sb.ToString();
    }

    /// <summary>URL やブラウザー名は攻撃者が決められる。= などで始まると Excel が式として動かすので、文字にする</summary>
    private static string Cell(string s) => "\"" + (s.Length > 0 && "=+-@\t\r".Contains(s[0]) ? "'" : "") + s.Replace("\"", "\"\"") + "\"";
}
