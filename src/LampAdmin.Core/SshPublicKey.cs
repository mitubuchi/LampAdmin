// GethPi の SubPi.Core/Control/NodeSetupScript.cs から写した。直したら両方に入れること
#nullable disable
using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace LampAdmin.Core
{
    /// <summary>管理ツールの公開鍵（<c>.pub</c> の 1 行）</summary>
    public class SshPublicKey
    {
        private static readonly Regex Line = new Regex(
            @"^(ssh-ed25519|ecdsa-sha2-nistp256|ecdsa-sha2-nistp384|ecdsa-sha2-nistp521|ssh-rsa) ([A-Za-z0-9+/]+={0,3})( [A-Za-z0-9@._-]{1,64})?$");

        private SshPublicKey() { }

        public string KeyType { get; private set; }
        public string Base64  { get; private set; }
        public string Comment { get; private set; }

        /// <summary>ssh-keygen -l と同じ形（SHA256:…、末尾の = は付けない）</summary>
        public string Fingerprint
        {
            get
            {
                using (var sha = SHA256.Create())
                    return "SHA256:" + Convert.ToBase64String(sha.ComputeHash(Convert.FromBase64String(Base64))).TrimEnd('=');
            }
        }

        /// <summary>ノードに書く形。コメントは付けても付けなくてもよい</summary>
        public string ToLine()
        {
            return KeyType + " " + Base64 + (string.IsNullOrEmpty(Comment) ? "" : " " + Comment);
        }

        /// <summary>
        /// .pub の 1 行を読む。<b>スクリプトに埋め込むので、形が厳密に合うものだけを通す</b>
        /// （引用符・改行・<c>$</c> などが紛れ込めば、ノードで root として実行されてしまう）。
        /// 中身の鍵の種類が行頭の種類と一致することも確かめる。
        /// </summary>
        public static SshPublicKey Parse(string text)
        {
            if (text == null) throw new FormatException("公開鍵が空");
            var line = text.Trim();
            var m = Line.Match(line);
            if (!m.Success) throw new FormatException("公開鍵の形ではない（1 行の ssh-ed25519 AAAA… を想定）");

            byte[] blob;
            try { blob = Convert.FromBase64String(m.Groups[2].Value); }
            catch (FormatException) { throw new FormatException("公開鍵の base64 が壊れている"); }

            if (blob.Length < 4) throw new FormatException("公開鍵が短すぎる");
            var len = (blob[0] << 24) | (blob[1] << 16) | (blob[2] << 8) | blob[3];
            if (len <= 0 || 4 + len > blob.Length || Encoding.ASCII.GetString(blob, 4, len) != m.Groups[1].Value)
                throw new FormatException("公開鍵の中身の種類が行頭と一致しない");

            return new SshPublicKey
            {
                KeyType = m.Groups[1].Value,
                Base64  = m.Groups[2].Value,
                Comment = m.Groups[3].Success ? m.Groups[3].Value.Trim() : null
            };
        }

        public static SshPublicKey Load(string path)
        {
            return Parse(File.ReadAllText(path, new UTF8Encoding(false)));
        }
    }
}
