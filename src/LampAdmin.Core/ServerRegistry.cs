using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace LampAdmin.Core;

/// <summary>管理するサーバー 1 台</summary>
public class ServerEntry
{
    public string Name { get; set; } = "";
    /// <summary>known_hosts に入っているのと同じ名前（または番地）</summary>
    public string Host { get; set; } = "";
    public int Port { get; set; } = 22;
    /// <summary>管理 PC から開けるかを見る URL</summary>
    public List<string> Urls { get; set; } = new();

    /// <summary>直すところ。無ければ null</summary>
    public string? Validate()
    {
        if (string.IsNullOrWhiteSpace(Name)) return "名前を入れてください";
        if (!Regex.IsMatch(Host, @"^[A-Za-z0-9:][A-Za-z0-9.:_-]{0,252}$")) return "ホスト名か IP アドレスの形が違います";
        if (Port is < 1 or > 65535) return "ポートは 1〜65535 です";
        foreach (var u in Urls)
            if (!Uri.TryCreate(u, UriKind.Absolute, out var uri) || (uri.Scheme != "http" && uri.Scheme != "https"))
                return "URL の形が違います: " + u;
        return null;
    }
}

/// <summary>設定（%APPDATA%\LampAdmin\servers.json）。秘密は入れない</summary>
public class ServerRegistry
{
    public string? KeyPath { get; set; }
    public string? KnownHostsPath { get; set; }
    public List<ServerEntry> Servers { get; set; } = new();

    private static readonly JsonSerializerOptions Json = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    };

    public static string DefaultPath => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "LampAdmin", "servers.json");

    public string EffectiveKeyPath => string.IsNullOrWhiteSpace(KeyPath)
        ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".ssh", "lamp-admin")
        : KeyPath;

    public string EffectiveKnownHostsPath => string.IsNullOrWhiteSpace(KnownHostsPath) ? KnownHosts.DefaultPath : KnownHostsPath;

    public static ServerRegistry Load(string path) =>
        File.Exists(path) ? JsonSerializer.Deserialize<ServerRegistry>(File.ReadAllText(path), Json) ?? new() : new();

    public void Save(string path)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        // 途中で落ちても元の一覧を失わないよう、書き終えてから入れ替える
        var tmp = path + ".tmp";
        File.WriteAllText(tmp, JsonSerializer.Serialize(this, Json));   // 既定で BOM 無し UTF-8
        File.Move(tmp, path, true);
    }
}
