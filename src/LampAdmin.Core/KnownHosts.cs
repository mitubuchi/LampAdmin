// GethPi の SubPi.Core/Control から写した。直したら両方に入れること
#nullable disable
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace LampAdmin.Core
{
    public enum HostKeyVerdict
    {
        /// <summary>known_hosts の鍵と一致した</summary>
        Trusted,
        /// <summary>🔴 known_hosts にこのホストの同じ種類の鍵があり、それと違う（なりすましか、機械を作り直した）</summary>
        Mismatch,
        /// <summary>known_hosts にこのホストのこの種類の鍵が無い</summary>
        Unknown
    }

    /// <summary>
    /// OpenSSH の known_hosts でホスト鍵を確かめる。
    ///
    /// <para>
    /// SSH.NET は既定で<b>どのホスト鍵でも受け入れる</b>。そのままだと、ノードになりすました機械に
    /// 再起動の命令を送り、偽の状態を読まされても気づけない。
    /// 独自の信頼リストは作らず、<b>人がふだん <c>ssh &lt;管理者&gt;@…</c> で確かめて貯めた known_hosts をそのまま使う</b>。
    /// 知らないホストへは繋がない（初回に自動で信頼することはしない）。
    /// </para>
    ///
    /// <para>
    /// 読むのは平文の行と、ハッシュ化された行（<c>|1|salt|hash</c>）。
    /// <c>@cert-authority</c> は扱わない（使っていない）。<c>@revoked</c> は一致したら拒否する。
    /// </para>
    /// </summary>
    public class KnownHosts
    {
        private class Entry
        {
            public string   Marker;     // null / "@revoked" / "@cert-authority"
            public string[] Patterns;   // 平文の行
            public byte[]   Salt;       // ハッシュ化された行
            public byte[]   Hash;
            public string   KeyType;
            public byte[]   Key;
        }

        private readonly List<Entry> _entries = new List<Entry>();

        public static string DefaultPath
        {
            get
            {
                return Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".ssh", "known_hosts");
            }
        }

        public static KnownHosts Load(string path)
        {
            var kh = new KnownHosts();
            if (string.IsNullOrWhiteSpace(path) || !File.Exists(path)) return kh;

            foreach (var raw in File.ReadAllLines(path, new UTF8Encoding(false)))
            {
                var e = ParseLine(raw);
                if (e != null) kh._entries.Add(e);
            }
            return kh;
        }

        public static KnownHosts Parse(string text)
        {
            var kh = new KnownHosts();
            foreach (var raw in (text ?? "").Split('\n'))
            {
                var e = ParseLine(raw.TrimEnd('\r'));
                if (e != null) kh._entries.Add(e);
            }
            return kh;
        }

        private static Entry ParseLine(string raw)
        {
            var line = raw.Trim();
            if (line.Length == 0 || line[0] == '#') return null;

            var f = Regex.Split(line, @"\s+");
            var i = 0;
            var e = new Entry();

            if (f[0].StartsWith("@", StringComparison.Ordinal))
            {
                e.Marker = f[0];
                i = 1;
            }
            if (f.Length < i + 3) return null;

            var hosts = f[i];
            e.KeyType = f[i + 1];

            try { e.Key = Convert.FromBase64String(f[i + 2]); }
            catch (FormatException) { return null; }

            if (hosts.StartsWith("|1|", StringComparison.Ordinal))
            {
                var parts = hosts.Split('|');     // "", "1", salt, hash
                if (parts.Length != 4) return null;
                try
                {
                    e.Salt = Convert.FromBase64String(parts[2]);
                    e.Hash = Convert.FromBase64String(parts[3]);
                }
                catch (FormatException) { return null; }
            }
            else
            {
                e.Patterns = hosts.Split(',');
            }
            return e;
        }

        /// <summary>known_hosts での名前。22 番以外は <c>[host]:port</c>。OpenSSH と同じく小文字にする</summary>
        public static string HostName(string host, int port)
        {
            var h = (host ?? "").Trim().ToLowerInvariant();
            return port == 22 ? h : "[" + h + "]:" + port;
        }

        /// <summary>このホストについて known_hosts にある鍵の種類（ssh-ed25519 等）</summary>
        public IList<string> KeyTypesFor(string host, int port)
        {
            var name = HostName(host, port);
            return _entries.Where(e => e.Marker == null && Matches(e, name))
                           .Select(e => e.KeyType)
                           .Distinct(StringComparer.Ordinal)
                           .ToList();
        }

        /// <param name="keyBlob">SSH の公開鍵ブロブ（known_hosts の base64 を戻したものと同じ形）</param>
        public HostKeyVerdict Verify(string host, int port, string keyType, byte[] keyBlob)
        {
            var name     = HostName(host, port);
            var matching = _entries.Where(e => Matches(e, name)).ToList();

            if (matching.Any(e => e.Marker == "@revoked" && SameKey(e, keyType, keyBlob)))
                return HostKeyVerdict.Mismatch;

            var plain = matching.Where(e => e.Marker == null && e.KeyType == keyType).ToList();
            if (plain.Any(e => SameKey(e, keyType, keyBlob))) return HostKeyVerdict.Trusted;
            if (plain.Count > 0) return HostKeyVerdict.Mismatch;
            return HostKeyVerdict.Unknown;
        }

        private static bool SameKey(Entry e, string keyType, byte[] keyBlob)
        {
            return e.KeyType == keyType && keyBlob != null && e.Key.SequenceEqual(keyBlob);
        }

        private static bool Matches(Entry e, string name)
        {
            if (e.Hash != null)
            {
                using (var hmac = new HMACSHA1(e.Salt))
                {
                    var h = hmac.ComputeHash(Encoding.ASCII.GetBytes(name));
                    return h.SequenceEqual(e.Hash);
                }
            }

            var hit = false;
            foreach (var p in e.Patterns)
            {
                var negate  = p.StartsWith("!", StringComparison.Ordinal);
                var pattern = (negate ? p.Substring(1) : p).ToLowerInvariant();
                if (!Glob(pattern, name)) continue;
                if (negate) return false;     // 否定に当たったら、この行は当てはまらない
                hit = true;
            }
            return hit;
        }

        private static bool Glob(string pattern, string text)
        {
            if (pattern.IndexOf('*') < 0 && pattern.IndexOf('?') < 0) return pattern == text;
            var re = "^" + Regex.Escape(pattern).Replace(@"\*", ".*").Replace(@"\?", ".") + "$";
            return Regex.IsMatch(text, re);
        }
    }
}
