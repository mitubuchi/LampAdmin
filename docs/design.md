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

### 導入（`SetupRunner.cs`）

「設定ヘルプ」で EC2 のキーペアを選ぶと、アプリが管理者で 1 回だけ繋ぎ、導入スクリプトを sudo で流す。外の `ssh`・`scp` は使わない
（手順が多くて間違えやすく、`.pem` のアクセス権でも止まるため）。

- 管理者の鍵は、中身も場所も保存しない。使うのは導入のときだけ
- スクリプトは標準入力で送り、SHA-256 で全部届いたことを確かめてから流す。欠けていたら何も実行しない
- 知らないホストは、指紋を見せて**人が認めたときだけ** known_hosts に足す（ssh の yes と同じ）。前に覚えた鍵と違うときは、認める選択肢を出さない
- RSA の鍵では SHA-1 の署名（`ssh-rsa`）を出さない。SSH.NET が先に試し、そこで切断するサーバーがあった
- 前の管理ツールの鍵は消さない（別の PC の鍵かもしれないため）。入れ替えたときは手で消す

## 2. 命令

| 命令 | 内容 |
|---|---|
| `status` / `configtest` | 状態と設定の検査 |
| `updates` | 一覧を取り寄せて、更新・カーネルの版・セキュリティ勧告を返す（入れない） |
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

### OS・カーネルと脆弱性（`OsAssessment.cs`）

GethPi の `UpdateAssessment` を元にした。サーバーは入っている版だけを返し、新しい版があるかは更新の一覧と突き合わせて決める。

- **CVE の一覧は、配布元が修正を出したのに入っていないものだけ。** 修正がまだ出ていない脆弱性は載らない。
  `dnf` / `yum` の `updateinfo` を読む（`list` に対象のパッケージ、`info` に CVE の番号があるので、勧告の番号で合わせる）
- 重要度は勧告に付くもので、CVE ごとの点数ではない
- Ubuntu・Debian は apt に勧告の一覧が無いので出さない。セキュリティ更新の件数で判断する
- 上流（kernel.org）との差は「参考」に留める。配布元が修正を先に取り込んでいることがある。Ubuntu・Debian の `x.y.0-番号-名前` は比べない
- kernel.org は管理 PC が 6 時間に 1 度読む。サーバーの情報は送らない
- 道具が古いサーバーは項目を返さない。そのときは「道具が古い」と出し、最新とは言わない

## 5. OS ごとの違い（踏みやすいところ）

- Amazon Linux 2 は systemd 219・bash 4.2。`systemctl show --value`、`StandardOutput=file:`、空の配列の展開は使えない
- Amazon Linux 2023 はリポジトリが版に固定される。`--releasever=latest` を付けないと、古いまま「更新なし」と見える
- Amazon Linux 2 の yum は、`updateinfo info` で `Updated` の行を改行せず、`CVEs` を同じ行に続ける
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

PEM を選ぶ導入（2026-12-31）は、手元に立てた試験用の SSH サーバーと偽の sudo で確かめた。鍵違い・パスフレーズ違い・途中で欠けたとき・sudo が使えないとき・ホスト鍵が違うときも含む。

OS・脆弱性（2026-12-31）は、dnf 4 と yum 3 の原典から形を写した偽の出力で確かめた。awk は gawk と mawk の両方。kernel.org は実物を読んだ。

**まだ**: 実機での OS・脆弱性の読み取り、PEM を選ぶ導入、サービスの操作・更新・OS の再起動。ほかの OS（Ubuntu・Debian など）。
最初は、壊れても困らない EC2 で、導入 → 状態 → チェック → 再起動 → 更新の順に確かめる。
