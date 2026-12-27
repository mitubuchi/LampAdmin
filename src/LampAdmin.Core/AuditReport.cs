using System.Net;

namespace LampAdmin.Core;

public record ListenPort(string Address, int Port, string Process)
{
    public bool IsLoopback
    {
        get
        {
            var a = Address.Split('%')[0].Trim('[', ']');
            return IPAddress.TryParse(a, out var ip) && IPAddress.IsLoopback(ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip);
        }
    }
}
public record CertInfo(string Path, DateTimeOffset? Expires);

/// <summary>lamp-ctl audit の答え。サーバーは事実だけを返し、良し悪しは <see cref="SecurityAssessment"/> が決める</summary>
public class AuditReport
{
    public DateTimeOffset ReceivedAt { get; set; } = DateTimeOffset.Now;
    private readonly Dictionary<string, string> _facts = new(StringComparer.Ordinal);
    public List<ListenPort> Listens { get; } = new();
    public List<CertInfo> Certs { get; } = new();
    public List<string> Exposed { get; } = new();
    public Dictionary<string, int> Writable { get; } = new();

    /// <summary>取れなかった項目は null（「問題なし」とは区別する）</summary>
    public string? Fact(string name) => _facts.TryGetValue(name, out var v) && v.Length > 0 ? v : null;
    public bool Has(string name) => _facts.ContainsKey(name);

    public static AuditReport Parse(string output)
    {
        var r = new AuditReport();
        foreach (var l in Ctl.Lines(output, Ctl.Audit, "lamp-ctl-audit/1"))
            switch (l[0])
            {
                case "listen" when l.Length >= 4 && Ctl.Int(l[2]) is int p: r.Listens.Add(new(l[1], p, l[3])); break;
                case "cert" when l.Length >= 3: r.Certs.Add(new(l[1], Ctl.Time(l[2]))); break;
                case "exposed": r.Exposed.Add(l[1]); break;
                case "writable" when l.Length >= 3 && Ctl.Int(l[2]) is int n: r.Writable[l[1]] = n; break;
                case "docroot": break;
                default: r._facts[l[0]] = l[1]; break;
            }
        return r;
    }
}
