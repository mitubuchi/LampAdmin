using System.Text.RegularExpressions;

namespace LampAdmin.Core;

/// <summary>サポートの終わる日。🔴 手で書いた表（2026-12-28 時点）。新しい版が出たら足す。無い版は「分からない」と出す</summary>
public static class SupportDates
{
    public const string AsOf = "2026-12-28";

    private static readonly Dictionary<string, DateTime> Os = new()
    {
        ["amzn 2"] = new(2026, 6, 30), ["amzn 2023"] = new(2029, 6, 30),
        // Ubuntu は標準サポートの月末（ESM は含めない）、Debian は LTS の終わり
        ["ubuntu 18.04"] = new(2023, 5, 31), ["ubuntu 20.04"] = new(2025, 5, 31), ["ubuntu 22.04"] = new(2027, 4, 30),
        ["ubuntu 24.04"] = new(2029, 4, 30), ["ubuntu 26.04"] = new(2031, 4, 30),
        ["debian 10"] = new(2024, 6, 30), ["debian 11"] = new(2026, 8, 31), ["debian 12"] = new(2028, 6, 30), ["debian 13"] = new(2030, 6, 30),
    };
    private static readonly Dictionary<string, DateTime> Php = new()
    {
        ["5.4"] = new(2015, 9, 3), ["5.5"] = new(2016, 7, 21), ["5.6"] = new(2018, 12, 31), ["7.0"] = new(2019, 1, 10), ["7.1"] = new(2019, 12, 1),
        ["7.2"] = new(2020, 11, 30), ["7.3"] = new(2021, 12, 6), ["7.4"] = new(2022, 11, 28),
        ["8.0"] = new(2023, 11, 26), ["8.1"] = new(2025, 12, 31), ["8.2"] = new(2026, 12, 31),
        ["8.3"] = new(2027, 12, 31), ["8.4"] = new(2028, 12, 31), ["8.5"] = new(2029, 12, 31), ["8.6"] = new(2030, 12, 31),
    };
    private static readonly Dictionary<string, DateTime> Maria = new()
    {
        ["5.5"] = new(2020, 4, 11), ["10.2"] = new(2022, 5, 23), ["10.3"] = new(2023, 5, 25), ["10.4"] = new(2024, 6, 18),
        ["10.5"] = new(2025, 6, 24), ["10.6"] = new(2026, 7, 6), ["10.11"] = new(2028, 2, 16), ["11.4"] = new(2029, 5, 29), ["11.8"] = new(2028, 6, 4),
    };

    public static DateTime? OsEnd(string? id, string? version) => Os.TryGetValue(id + " " + version, out var d) ? d : null;

    public static DateTime? PhpEnd(string? v)
    {
        var m = Regex.Match(v ?? "", @"^(\d+)\.(\d+)");
        if (!m.Success) return null;
        return Php.TryGetValue(m.Value, out var d) ? d : null;
    }

    /// <summary>mariadbd --version の文から系列を取る。MySQL は null</summary>
    public static string? MariaSeries(string? v)
    {
        var m = Regex.Match(v ?? "", @"(\d+\.\d+)\.\d+-MariaDB");
        return m.Success ? m.Groups[1].Value : null;
    }

    public static DateTime? MariaEnd(string? series) => series != null && Maria.TryGetValue(series, out var d) ? d : null;
}
