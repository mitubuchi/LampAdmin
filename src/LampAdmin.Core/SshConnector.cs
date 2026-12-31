using System.Text;
using Renci.SshNet;
using Renci.SshNet.Security;

namespace LampAdmin.Core;

/// <summary>ホスト鍵を確かめられなかったので繋がなかった</summary>
public class HostKeyRejectedException(string host, HostKeyVerdict verdict, string keyType, string fingerprint, byte[] key, bool first) : Exception(
    verdict == HostKeyVerdict.Mismatch
        ? $"{host} のホスト鍵が known_hosts と違う（{keyType} SHA256:{fingerprint}）。なりすましか、サーバーを作り直したか・IP が別のサーバーに移ったかを確かめるまで繋がない"
        : $"{host} のホスト鍵が known_hosts に無い（{keyType} SHA256:{fingerprint}）。「設定ヘルプ」の導入か、ssh <管理者>@{host} で一度入って確かめてください")
{
    public string KeyType => keyType;
    public string Fingerprint => "SHA256:" + fingerprint;
    public byte[] Key => key;
    /// <summary>このホストの鍵を 1 つも知らない。<b>人が指紋を見て決めたときだけ</b>覚えてよい。違う鍵を受け取ったときは false</summary>
    public bool CanRemember => first && verdict == HostKeyVerdict.Unknown;
}

/// <summary>known_hosts でホスト鍵を確かめてから繋ぐ。日ごろの接続と導入の両方がここを通る</summary>
public static class SshConnector
{
    public static async Task<SshClient> ConnectAsync(string host, int port, string user, PrivateKeyFile key, string knownHostsPath, CancellationToken ct)
    {
        // 毎回読み直す。人が ssh で新しいサーバーを確かめたら、すぐ効くように
        var known = KnownHosts.Load(knownHostsPath);
        var info = new ConnectionInfo(host, port, user, new PrivateKeyAuthenticationMethod(user, new ModernKey(key))) { Timeout = TimeSpan.FromSeconds(8) };

        // known_hosts にある種類の鍵だけを求める。絞らないと、別の種類の鍵を受け取って正しいサーバーを拒むことがある
        var types = known.KeyTypesFor(host, port);
        if (types.Count > 0)
            foreach (var alg in info.HostKeyAlgorithms.Keys.ToList())
                if (KeyType(alg) is string t && !types.Contains(t)) info.HostKeyAlgorithms.Remove(alg);

        HostKeyRejectedException? rejected = null;
        var client = new SshClient(info) { KeepAliveInterval = TimeSpan.FromSeconds(30) };
        client.HostKeyReceived += (_, e) =>
        {
            var v = known.Verify(host, port, e.HostKeyName, e.HostKey);
            e.CanTrust = v == HostKeyVerdict.Trusted;       // SSH.NET は既定でどの鍵でも受け入れる
            if (!e.CanTrust) rejected = new(host, v, e.HostKeyName, e.FingerPrintSHA256, e.HostKey, types.Count == 0);
        };
        try
        {
            await client.ConnectAsync(ct).ConfigureAwait(false);
            return client;
        }
        catch (Exception)
        {
            client.Dispose();
            if (rejected != null) throw rejected;
            throw;
        }
    }

    /// <summary>人が確かめたホスト鍵を known_hosts に足す（ssh の yes と同じ）。前からある行には触れない</summary>
    public static void Remember(string knownHostsPath, string host, int port, HostKeyRejectedException e)
    {
        if (!e.CanRemember) throw new InvalidOperationException("前に覚えた鍵と違うので、足さない");
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(knownHostsPath))!);
        using var f = new FileStream(knownHostsPath, FileMode.OpenOrCreate, FileAccess.ReadWrite);
        var lead = "";
        if (f.Length > 0)
        {
            f.Seek(-1, SeekOrigin.End);
            if (f.ReadByte() != '\n') lead = "\n";      // 最後の行に続けて書くと、その行まで壊す
        }
        f.Seek(0, SeekOrigin.End);
        f.Write(Encoding.ASCII.GetBytes($"{lead}{KnownHosts.HostName(host, port)} {e.KeyType} {Convert.ToBase64String(e.Key)}\n"));
    }

    /// <summary>
    /// RSA の鍵（EC2 の .pem に多い）で SHA-1 の署名を出さない。SSH.NET は ssh-rsa を先に試し、
    /// それを断って切断するサーバーでは、次の rsa-sha2 まで進めない
    /// </summary>
    private sealed class ModernKey(IPrivateKeySource key) : IPrivateKeySource
    {
        public IReadOnlyCollection<HostAlgorithm> HostKeyAlgorithms { get; } = key.HostKeyAlgorithms.Where(a => a.Name != "ssh-rsa").ToList();
    }

    private static string? KeyType(string alg) => alg switch
    {
        "ssh-ed25519" => alg,
        "ssh-rsa" or "rsa-sha2-256" or "rsa-sha2-512" => "ssh-rsa",
        "ecdsa-sha2-nistp256" or "ecdsa-sha2-nistp384" or "ecdsa-sha2-nistp521" => alg,
        _ => null
    };
}
