// GethPi の SubPi.Core/Control から写した。直したら両方に入れること
#nullable disable
using System;
using System.IO;
using System.Text;

namespace LampAdmin.Core
{
    /// <summary>
    /// 秘密鍵ファイルについて、<b>中身を復号せずに分かること</b>だけを答える。
    ///
    /// <para>
    /// 用途は画面の出し分け（パスフレーズを求めるかどうか）である。
    /// 鍵の値はここでは扱わない。読み込みは SSH.NET に任せる。
    /// </para>
    /// </summary>
    public static class SshPrivateKey
    {
        private const string OpenSshBegin = "-----BEGIN OPENSSH PRIVATE KEY-----";
        private const string OpenSshEnd   = "-----END OPENSSH PRIVATE KEY-----";
        private const string Magic        = "openssh-key-v1\0";

        /// <summary>
        /// パスフレーズが要るか。判断できないときは false（要らない前提で読みにいき、
        /// 違えば SSH.NET が失敗するので、そこで気づける）。
        /// </summary>
        public static bool IsEncrypted(string path)
        {
            if (string.IsNullOrWhiteSpace(path) || !File.Exists(path)) return false;

            string text;
            try { text = File.ReadAllText(path, new UTF8Encoding(false)); }
            catch (IOException) { return false; }

            // 旧来の PEM（ssh-keygen -m PEM）と PKCS#8 は見出しで分かる
            if (text.IndexOf("Proc-Type: 4,ENCRYPTED", StringComparison.Ordinal) >= 0) return true;
            if (text.IndexOf("-----BEGIN ENCRYPTED PRIVATE KEY-----", StringComparison.Ordinal) >= 0) return true;

            var begin = text.IndexOf(OpenSshBegin, StringComparison.Ordinal);
            var end   = text.IndexOf(OpenSshEnd, StringComparison.Ordinal);
            if (begin < 0 || end <= begin) return false;

            var body = text.Substring(begin + OpenSshBegin.Length, end - begin - OpenSshBegin.Length);
            byte[] blob;
            try { blob = Convert.FromBase64String(body.Replace("\r", "").Replace("\n", "").Trim()); }
            catch (FormatException) { return false; }

            // openssh-key-v1\0 のあとは、最初の文字列が暗号の名前。"none" なら暗号化されていない
            var magic = Encoding.ASCII.GetBytes(Magic);
            if (blob.Length < magic.Length + 4) return false;
            for (var i = 0; i < magic.Length; i++)
                if (blob[i] != magic[i]) return false;

            var p   = magic.Length;
            var len = (blob[p] << 24) | (blob[p + 1] << 16) | (blob[p + 2] << 8) | blob[p + 3];
            if (len <= 0 || p + 4 + len > blob.Length) return false;

            var cipher = Encoding.ASCII.GetString(blob, p + 4, len);
            return cipher != "none";
        }
    }
}
