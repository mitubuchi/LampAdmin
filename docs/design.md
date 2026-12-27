# 設計

GethPi の SubPi.Wpf「ノードの管理」（`GethPi/docs/node-control.md`）と同じ仕組みを、LAMP に合わせて作り直したもの。
SubPi.Core は参照しない（Nethereum などチェーンの部品まで付いてくるため）。`KnownHosts.cs`・`SshPrivateKey.cs`・`SshPublicKey.cs` は写しで、直したら両方に入れる。

## 1. 構成と守り

```
LampAdmin（WPF）── SSH（専用の鍵）──▶ lamp-ops ──▶ lamp-ctl ──sudo──▶ lamp-priv（root）
```

| 層 | すること |
|---|---|
| `authorized_keys` の `command=…,restrict` | シェル・転送・TTY を使わせず、必ず `lamp-ctl` を通す |
| `lamp-ctl` | 決めた単語とだけ照合する。受け取った文字列を実行しない |
| sudoers | `lamp-ops` が root で呼べるのは `lamp-priv` だけ |
| `lamp-priv` | 引数をもう一度照合する。**ここが権限の境界** |

GethPi は sudoers に命令を 1 つずつ書いているが、ここでは `lamp-priv` 1 本にした。`php8.3-fpm` のように名前が版で変わることと、
再起動の前の設定の検査をサーバー側で必ず通すため。その代わり `lamp-priv` を直すときは、照合を緩めないこと。

**鍵が漏れたとき**: 状態を読む、サービスを止める、OS を再起動する、更新を入れる、はできてしまう。
ファイルの中身・DB の中身・任意の命令は、できない。止めるにはサーバーの `lamp-ops` を消す（削除用スクリプト）。

## 2. 命令

| 命令 | 内容 |
|---|---|
| `status` / `configtest` | 状態と設定の検査 |
| `updates` | 一覧を取り寄せて、更新を数える（入れない） |
| `audit` | セキュリティの事実を集める。良し悪しは管理ツール（`SecurityAssessment.cs`）が決める |
| `start` `stop` `restart` `reload` ＋ サービス | `httpd` `apache2` `php-fpm` `phpX.Y-fpm` `mariadb` `mysqld` `mysql` だけ |
| `upgrade all` / `upgrade security` | `lamp-upgrade@.service` を起こして、待たずに戻る |
| `reboot` | OS の再起動 |

**電源を切る操作は無い。** EC2 は、OS からの停止で「終了（削除）」になる設定があり、IP アドレスも変わりうるため。停止は AWS のコンソールで行う。

## 3. 操作の安全装置（`ActionGuard.cs`）

- 押した瞬間に読み直して判定する。状態が 2 分より古い・更新の途中なら、しない
- 設定の検査に通らなければ、起動・再起動・再読み込み・OS の再起動をしない（止めることはできる）
- OS の再起動では、動いているのに自動起動しないサービスを警告する
- 停止と OS の再起動は、サーバーの名前を打ち込んで確かめる
- 状態を変える命令は送り直さない。送ったあとは読み直し、本当に動いているかまで見る

## 4. セキュリティチェックの範囲

見つけて示すまで。設定は変えない。**読めなかった項目を「良好」とは言わない。**

見ていないもの: セキュリティグループと IAM（サーバーの中からは見えない）、WordPress などアプリの穴、マルウェア、ログの中の攻撃の跡、
TLS の版と暗号、パスワードの強さ。

- PHP と MariaDB の期限は開発元のもの。OS の配布元が修正を続けていることがある
- 期限の表は `SupportDates.cs` に手で書いてある。**年に 1 度は見直す**
- DB のパスワードは持たない。root がソケット認証で入れるときだけ、DB のユーザーを調べる

## 5. OS ごとの違い（踏みやすいところ）

- Amazon Linux 2 は systemd 219・bash 4.2。`systemctl show --value`、`StandardOutput=file:`、空の配列の展開は使えない
- Amazon Linux 2023 はリポジトリが版に固定される。`--releasever=latest` を付けないと、古いまま「更新なし」と見える
- Ubuntu 26.04 の sudo は sudo-rs。`Defaults … requiretty` を知らず、sudoers のファイルごと拒む
- apt に「セキュリティだけ」は無いので、配布元が `*-security` のものを名前で渡す

## 6. 確かめたこと・まだのこと

確かめた（2026-12-28）: WSL の Ubuntu 26.04 で、OS の道具（systemctl・apt・dnf・yum・rpm・apachectl・DB など）を偽物にした試験。
命令の拒否、設定が壊れているときに再起動しないこと、更新中に断ること、導入スクリプトを 2 回流すこと、取り除くこと。C# の判定と読み取り。画面の描画。

実機（2026-12-28、本人が実施）: EC2 1 台（ユーザーは `ec2-user`。Amazon Linux 2023.12・PHP 8.6・MariaDB 10.5）で、導入スクリプトが「完了」まで通り、
アプリから SSH で繋いで状態が「正常」と出て、セキュリティチェックも最後まで通った。

- phpMyAdmin に付いてくる SQL を「危険」と数えていたので、phpMyAdmin がある、という注意に改めた

- `.pem` を `C:\AWS` のような場所に置くと、`Authenticated Users` が読めるため ssh が鍵を使わない（`UNPROTECTED PRIVATE KEY FILE`）。
  `icacls <鍵> /inheritance:r /grant:r "${env:USERNAME}:R"` で自分だけにする

**まだ**: 実機でのサービスの操作・更新・OS の再起動。ほかの OS（Ubuntu・Debian など）。
最初は、壊れても困らない EC2 で、導入 → 状態 → チェック → 再起動 → 更新の順に確かめる。
