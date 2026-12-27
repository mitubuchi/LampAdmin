using System.Text;

namespace LampAdmin.Core;

/// <summary>
/// サーバーに lamp-ops を用意するスクリプトを作る。サーバーに置くものは tools/ の実物を埋め込む。
/// 何度流してもよい（道具は上書きするので更新にも使う。別の管理 PC の鍵は消さない）
/// </summary>
public static class SetupScript
{
    private const string Eof = "LAMPADMIN_EOF";

    public static string Resource(string name)
    {
        using var s = typeof(SetupScript).Assembly.GetManifestResourceStream("tools." + name) ?? throw new InvalidOperationException("埋め込みが無い: " + name);
        using var r = new StreamReader(s, new UTF8Encoding(false));
        var t = r.ReadToEnd().Replace("\r\n", "\n");
        if (t.Split('\n').Contains(Eof)) throw new InvalidOperationException("区切り文字が中にある: " + name);
        return t.EndsWith('\n') ? t : t + "\n";
    }

    public static string AuthorizedKeysLine(SshPublicKey key) => "command=\"/usr/local/bin/lamp-ctl\",restrict " + key.ToLine();

    public static string Build(SshPublicKey key)
    {
        string Put(string name, string dest, string mode, string check) =>
            $"cat > \"$tmp\" <<'{Eof}'\n{Resource(name)}{Eof}\n{check}install -o root -g root -m {mode} \"$tmp\" {dest}\necho \"   {dest}\"\n";

        return $$"""
            #!/bin/bash
            # LampAdmin — 管理ツール専用のユーザー lamp-ops を用意する。管理ツールの鍵: {{key.Fingerprint}}
            set -euo pipefail
            [ "$(id -u)" -eq 0 ] || { echo "sudo で実行してください"; exit 1; }
            PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin; export PATH
            for c in bash curl systemctl visudo useradd sudo ss awk; do
              command -v "$c" >/dev/null || { echo "$c が無い"; exit 1; }
            done
            OPS=lamp-ops
            KEYLINE='{{AuthorizedKeysLine(key)}}'
            KEYB64='{{key.Base64}}'
            tmp=$(mktemp); trap 'rm -f "$tmp"' EXIT

            echo "== 1. ユーザー $OPS"
            # パスワードはロックされたまま（鍵でしか入れない）
            id "$OPS" >/dev/null 2>&1 || useradd --create-home --home-dir "/home/$OPS" --shell /bin/bash --user-group "$OPS"
            chmod 700 "/home/$OPS"

            echo "== 2. 道具"
            
            """.Replace("\r\n", "\n")
            + Put("lamp-ctl", "/usr/local/bin/lamp-ctl", "755", "bash -n \"$tmp\"\n")
            + Put("lamp-priv", "/usr/local/sbin/lamp-priv", "755", "bash -n \"$tmp\"\n")
            + Put("lamp-upgrade", "/usr/local/sbin/lamp-upgrade", "755", "bash -n \"$tmp\"\n")
            + Put("lamp-upgrade@.service", "/etc/systemd/system/lamp-upgrade@.service", "644", "")
            + Put("lamp-ops.sudoers", "/etc/sudoers.d/lamp-ops", "440", "chmod 440 \"$tmp\"\nvisudo -cf \"$tmp\" >/dev/null\n")
            + $$"""
            systemctl daemon-reload

            echo "== 3. 公開鍵"
            install -d -o "$OPS" -g "$OPS" -m 700 "/home/$OPS/.ssh"
            AK="/home/$OPS/.ssh/authorized_keys"
            touch "$AK"
            # 同じ鍵の行を外してから足す（sshd は最初に合った行を使うので、制限の無い古い行を残さない）
            awk -v k="$KEYB64" 'index($0, k) == 0' "$AK" > "$tmp"
            printf '%s\n' "$KEYLINE" >> "$tmp"
            cat "$tmp" > "$AK"; chown "$OPS:$OPS" "$AK"; chmod 600 "$AK"
            if command -v restorecon >/dev/null; then restorecon -R "/home/$OPS/.ssh" || true; fi

            echo "== 4. 確認"
            fail=0
            ng() { echo "   ❌ $1"; fail=1; }
            # sudo -l は許されるかを聞くだけで、実行しない
            may() { sudo -n -u "$OPS" sudo -n -l "$@" >/dev/null 2>&1; }
            call() { sudo -n -u "$OPS" env SSH_ORIGINAL_COMMAND="$1" /usr/local/bin/lamp-ctl 2>/dev/null || true; }
            may /usr/local/sbin/lamp-priv || ng "lamp-priv を呼べない"
            for c in /bin/bash "/usr/bin/cat /etc/shadow" "/usr/bin/systemctl stop sshd"; do if may $c; then ng "sudo が通ってしまう: $c"; fi; done
            for c in 'status; id' bash 'stop sshd' 'restart ssh'; do [ "$(call "$c")" = denied ] || ng "拒否されない: $c"; done
            out=$(call status)
            [ "${out%%$'\n'*}" = "$(printf 'format\tlamp-ctl/1')" ] || ng "status が返らない"
            printf '%s\n' "$out" | awk -F'\t' '$1=="svc" {print "   見つけたサービス: " $2 " (" $3 ")"}'
            if sshd -T 2>/dev/null | grep -qiE '^(allowusers|allowgroups) '; then echo "   ⚠ sshd に AllowUsers / AllowGroups がある。$OPS を足すこと"; fi
            if [ "$fail" -eq 0 ]; then echo "完了"; else echo "失敗した項目がある"; exit 1; fi

            """.Replace("\r\n", "\n");
    }

    public static string BuildRemoval() => """
        #!/bin/bash
        # LampAdmin — lamp-ops と道具を取り除く。Apache・PHP・DB には触れない
        set -euo pipefail
        [ "$(id -u)" -eq 0 ] || { echo "sudo で実行してください"; exit 1; }
        case "$(systemctl show -p ActiveState lamp-upgrade@all.service lamp-upgrade@security.service)" in *=activating*) echo "更新の途中。終わってから実行してください"; exit 1 ;; esac
        rm -f /etc/sudoers.d/lamp-ops /usr/local/bin/lamp-ctl /usr/local/sbin/lamp-priv /usr/local/sbin/lamp-upgrade \
              /etc/systemd/system/lamp-upgrade@.service /var/log/lamp-upgrade.log /var/log/lamp-upgrade.state
        systemctl daemon-reload
        if id lamp-ops >/dev/null 2>&1; then
          # 管理ツールが張ったままの接続が残っていると userdel が断る
          pkill -KILL -u lamp-ops 2>/dev/null || true
          sleep 1
          userdel --remove lamp-ops
        fi
        echo "取り除いた"

        """.Replace("\r\n", "\n");
}
