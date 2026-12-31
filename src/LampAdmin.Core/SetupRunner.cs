using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Renci.SshNet;
using Renci.SshNet.Common;

namespace LampAdmin.Core;

public record SetupResult(bool Ok, string Output);

/// <summary>
/// 管理者の鍵（EC2 のキーペア）で入り、導入スクリプトを送って sudo で流す。
/// 管理者の鍵を使うのはここだけで、繋ぐのは 1 回きり。鍵の中身も場所も保存しない
/// </summary>
public static class SetupRunner
{
    private const int Seconds = 180;

    public static bool IsAdminName(string s) => Regex.IsMatch(s, @"\A[a-z_][a-z0-9_-]{0,31}\z");

    public static PrivateKeyFile LoadKey(string path, string? passphrase)
    {
        try { return passphrase == null ? new(path) : new(path, passphrase); }
        catch (Exception ex)
        {
            throw new InvalidOperationException((passphrase == null ? "秘密鍵として読めない: " : "秘密鍵を開けない（パスフレーズ違い）: ") + path, ex);
        }
    }

    /// <summary>
    /// 標準入力で受け取ってファイルに置き、<b>全部届いたことを確かめてから</b>流す。
    /// 途中で切れたスクリプトを root で走らせないため
    /// </summary>
    public static string Command(string script) =>
        "f=$(mktemp) || exit 96; trap 'rm -f \"$f\"' EXIT; cat > \"$f\"; " +
        $"[ \"$(sha256sum < \"$f\" | cut -c1-64)\" = {Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(script)))} ] || {{ echo 'スクリプトが途中で欠けた。何も実行していない'; exit 97; }}; " +
        "sudo -n true 2>&1 || { echo 'このユーザーは、パスワード無しの sudo を使えない。何も実行していない'; exit 98; }; " +
        "sudo -n bash \"$f\" < /dev/null 2>&1";

    public static async Task<SetupResult> RunAsync(string host, int port, string admin, PrivateKeyFile key, string knownHostsPath, string script, CancellationToken ct)
    {
        if (!IsAdminName(admin)) throw new ArgumentException("管理者のユーザー名の形が違う: " + admin);
        SshClient client;
        try { client = await SshConnector.ConnectAsync(host, port, admin, key, knownHostsPath, ct).ConfigureAwait(false); }
        catch (SshAuthenticationException ex)
        {
            throw new InvalidOperationException($"{admin}@{host} に、この PEM では入れない。PEM と管理者のユーザー名（ec2-user・ubuntu・admin）が合っているかを確かめてください", ex);
        }
        using (client)
        {
            using var cmd = client.CreateCommand(Command(script));
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(TimeSpan.FromSeconds(Seconds));
            try
            {
                var run = cmd.ExecuteAsync(cts.Token);
                using (var input = cmd.CreateInputStream())
                    await input.WriteAsync(Encoding.UTF8.GetBytes(script), cts.Token).ConfigureAwait(false);
                await run.ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
                throw new TimeoutException($"{Seconds} 秒で終わらなかった。どこまで進んだかは分からない。もう一度実行してよい");
            }
            var output = ((cmd.Result ?? "") + (cmd.Error ?? "")).Trim();
            return new(cmd.ExitStatus == 0 && output.Split('\n')[^1].Trim() == "完了", output);
        }
    }
}
