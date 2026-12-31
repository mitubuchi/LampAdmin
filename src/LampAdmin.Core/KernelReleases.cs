using System.Text.Json;
using System.Text.RegularExpressions;

namespace LampAdmin.Core;

/// <summary>kernel.org が出している系列 1 つ（例 longterm 6.18.63）</summary>
public record KernelBranch(string Moniker, string Version, bool IsEol, DateTime Released);

/// <summary>
/// 上流（kernel.org）のカーネルの最新版。GethPi の KernelReleases を元にした。
/// 取りに行くだけで、サーバーの情報は送らない
/// </summary>
public static partial class KernelReleases
{
    public const string Url = "https://www.kernel.org/releases.json";
    private static readonly HttpClient Http = CreateClient();

    private static HttpClient CreateClient()
    {
        var c = new HttpClient { Timeout = TimeSpan.FromSeconds(15) };
        c.DefaultRequestHeaders.UserAgent.ParseAdd("LampAdmin");
        return c;
    }

    public static async Task<List<KernelBranch>> FetchAsync(CancellationToken ct) => Parse(await Http.GetStringAsync(Url, ct).ConfigureAwait(false));

    public static List<KernelBranch> Parse(string json)
    {
        using var d = JsonDocument.Parse(json);
        var l = new List<KernelBranch>();
        foreach (var r in d.RootElement.GetProperty("releases").EnumerateArray())
            l.Add(new(r.GetProperty("moniker").GetString() ?? "", r.GetProperty("version").GetString() ?? "", r.GetProperty("iseol").GetBoolean(),
                DateTimeOffset.FromUnixTimeSeconds(r.GetProperty("released").GetProperty("timestamp").GetInt64()).LocalDateTime));
        // 空の一覧を信じると、どの系列も「保守が終わった」ことになる
        return l.Count > 0 ? l : throw new FormatException("kernel.org の一覧が空");
    }

    [GeneratedRegex(@"\A(\d{1,4})\.(\d{1,4})(?:\.(\d{1,6}))?(?![\d.])")]
    private static partial Regex Head();

    /// <summary>
    /// uname -r から上流の版（例 6.18.62）を取り出す。Ubuntu・Debian の x.y.0-番号-名前 は、
    /// 番号を変えずに修正を当て続けるので上流と比べられない（null）
    /// </summary>
    public static Version? Upstream(string unameR) => Regex.IsMatch(unameR, @"\A\d+\.\d+\.\d+-\d+-") ? null : Read(unameR);

    /// <summary>rc は比べる相手にしない。出たばかりの系列は、しばらく mainline にだけ載る</summary>
    public static KernelBranch? Find(IEnumerable<KernelBranch> branches, Version v) =>
        branches.FirstOrDefault(b => b.Moniker is "stable" or "longterm" or "mainline" && !b.Version.Contains("-rc") && Read(b.Version) is { } x && x.Major == v.Major && x.Minor == v.Minor);

    public static Version? Read(string s) =>
        Head().Match(s) is { Success: true } m ? new(int.Parse(m.Groups[1].Value), int.Parse(m.Groups[2].Value), m.Groups[3].Success ? int.Parse(m.Groups[3].Value) : 0) : null;
}
