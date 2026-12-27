using System.Diagnostics;
using System.Net.Security;

namespace LampAdmin.Core;

public record SiteResult(string Url, bool Ok, string Text);

/// <summary>管理 PC からサイトを開いてみる。サーバーの中から見える 200 と、外から見えることは別なので</summary>
public static class SiteProbe
{
    public static async Task<SiteResult> CheckAsync(string url, CancellationToken ct)
    {
        DateTime? expires = null;
        using var h = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            SslOptions = new SslClientAuthenticationOptions
            {
                // 期限を控えるだけ。検証の結果はそのまま使う
                RemoteCertificateValidationCallback = (_, cert, _, errors) =>
                {
                    if (cert != null) expires = DateTime.Parse(cert.GetExpirationDateString());
                    return errors == SslPolicyErrors.None;
                }
            }
        };
        using var http = new HttpClient(h) { Timeout = TimeSpan.FromSeconds(10) };
        var sw = Stopwatch.StartNew();
        try
        {
            using var r = await http.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
            var code = (int)r.StatusCode;
            var text = $"{code}（{sw.ElapsedMilliseconds} ms）";
            if (code is >= 300 and < 400) text += " → " + r.Headers.Location;
            if (expires is { } e) text += $" 証明書はあと {(int)(e - DateTime.Now).TotalDays} 日";
            return new(url, code < 400, text);
        }
        catch (Exception ex) when (ex is HttpRequestException or OperationCanceledException && !ct.IsCancellationRequested)
        {
            return new(url, false, ex is OperationCanceledException ? "10 秒で答えが無い" : "開けない: " + (ex.InnerException?.Message ?? ex.Message));
        }
    }
}
