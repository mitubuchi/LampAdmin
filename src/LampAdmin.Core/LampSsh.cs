using Renci.SshNet;
using Renci.SshNet.Common;

namespace LampAdmin.Core;

/// <summary>
/// サーバーの lamp-ctl を SSH で呼ぶ。GethPi の SshNodeControl を元にした。
/// 接続はサーバーごとに張ったまま使い回し、1 本の接続で同時に走らせる命令は 1 つまで
/// </summary>
public sealed class LampSsh(string keyPath, string knownHostsPath) : IDisposable
{
    public const string User = "lamp-ops";

    private sealed class Connection
    {
        public readonly SemaphoreSlim Gate = new(1, 1);
        public SshClient? Client;
    }

    private readonly Dictionary<string, Connection> _connections = new(StringComparer.OrdinalIgnoreCase);
    private readonly SemaphoreSlim _keyGate = new(1, 1);
    private PrivateKeyFile? _key;
    private volatile bool _disposed;

    public bool IsKeyLoaded => _key != null;

    /// <summary>パスフレーズを聞く。null を返したら取りやめ。鍵の場所は渡した引数</summary>
    public Func<string, Task<string?>>? PassphraseProvider { get; set; }

    public async Task<ServerStatus> StatusAsync(ServerEntry s, CancellationToken ct) =>
        ServerStatus.Parse(await RunAsync(s, Ctl.Status, 40, true, ct).ConfigureAwait(false));

    /// <summary>一覧を配布元から取り寄せるので、1〜3 分かかることがある</summary>
    public async Task<UpdateReport> UpdatesAsync(ServerEntry s, CancellationToken ct) =>
        UpdateReport.Parse(await RunAsync(s, Ctl.Updates, 300, true, ct).ConfigureAwait(false));

    public async Task<AuditReport> AuditAsync(ServerEntry s, CancellationToken ct) =>
        AuditReport.Parse(await RunAsync(s, Ctl.Audit, 180, true, ct).ConfigureAwait(false));

    public async Task<WebLogReport> WebLogAsync(ServerEntry s, DateTimeOffset from, DateTimeOffset to, CancellationToken ct) =>
        WebLogReport.Parse(await RunAsync(s, Ctl.WebLog(from, to), 300, true, ct).ConfigureAwait(false));

    /// <summary>
    /// 状態を変える命令。してよいかの判定はしない（呼ぶ前に <see cref="ActionGuard"/> を通す）。
    /// <b>送り直さない。</b>切れたのを失敗と取り違えて 2 回実行しないため
    /// </summary>
    public async Task<ActionResult> ActAsync(ServerEntry s, string command, CancellationToken ct)
    {
        // 張ったままの接続が切れていると、送る前の失敗と区別できない。先に読む命令を通して生きた接続にする
        await RunAsync(s, Ctl.ConfigTest, 40, true, ct).ConfigureAwait(false);
        try
        {
            return ActionResult.Parse(await RunAsync(s, command, 180, false, ct).ConfigureAwait(false), command);
        }
        catch (SshConnectionException) when (command == Ctl.Reboot)
        {
            return new("ok", "reboot");     // 答えより先にサーバーが接続を切った
        }
    }

    private async Task<string> RunAsync(ServerEntry s, string command, int seconds, bool retry, CancellationToken ct)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        Connection? conn;
        lock (_connections)
        {
            var id = s.Host + ":" + s.Port;
            if (!_connections.TryGetValue(id, out conn)) _connections[id] = conn = new();
        }

        await conn.Gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            for (var attempt = 0; ; attempt++)
            {
                try
                {
                    if (conn.Client is not { IsConnected: true })
                    {
                        Drop(conn);
                        conn.Client = await ConnectAsync(s, ct).ConfigureAwait(false);
                    }
                    return await ExecuteAsync(conn.Client, command, seconds, ct).ConfigureAwait(false);
                }
                catch (SshConnectionException)
                {
                    Drop(conn);
                    if (attempt > 0 || !retry) throw;
                }
                catch (TimeoutException)
                {
                    Drop(conn);     // 答えの途中の接続を次の命令に使わない
                    throw;
                }
            }
        }
        finally { conn.Gate.Release(); }
    }

    private static async Task<string> ExecuteAsync(SshClient client, string command, int seconds, CancellationToken ct)
    {
        using var cmd = client.CreateCommand(command);
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(TimeSpan.FromSeconds(seconds));
        try { await cmd.ExecuteAsync(cts.Token).ConfigureAwait(false); }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            throw new TimeoutException($"{command} が {seconds} 秒で終わらなかった");
        }
        var output = cmd.Result ?? "";
        if (cmd.ExitStatus is int rc && rc != 0 && output.Trim() != "denied")
            throw new InvalidOperationException($"{command} が失敗した（終了コード {rc}）: {(cmd.Error ?? "").Trim()}");
        return output;
    }

    private async Task<SshClient> ConnectAsync(ServerEntry s, CancellationToken ct) =>
        await SshConnector.ConnectAsync(s.Host, s.Port, User, await LoadKeyAsync(ct).ConfigureAwait(false), knownHostsPath, ct).ConfigureAwait(false);

    private async Task<PrivateKeyFile> LoadKeyAsync(CancellationToken ct)
    {
        // 何台も同時に読むので、聞くのを 1 回にまとめる
        await _keyGate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (_key != null) return _key;
            if (!File.Exists(keyPath)) throw new InvalidOperationException("管理ツールの秘密鍵が無い: " + keyPath + "（「設定ヘルプ」の手順 1）");
            string? pass = null;
            if (SshPrivateKey.IsEncrypted(keyPath))
            {
                pass = PassphraseProvider == null ? null : await PassphraseProvider(keyPath).ConfigureAwait(false);
                if (pass == null) throw new OperationCanceledException("パスフレーズの入力を取りやめた");
            }
            try { return _key = pass == null ? new PrivateKeyFile(keyPath) : new PrivateKeyFile(keyPath, pass); }
            catch (Exception ex) { throw new InvalidOperationException((pass != null ? "秘密鍵を復号できない（パスフレーズ違い）: " : "秘密鍵を読めない: ") + keyPath, ex); }
        }
        finally { _keyGate.Release(); }
    }

    private static void Drop(Connection c)
    {
        try { c.Client?.Dispose(); } catch (Exception) { /* 切れた接続の後始末 */ }
        c.Client = null;
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        lock (_connections) foreach (var c in _connections.Values) Drop(c);
        _key?.Dispose();
    }
}
