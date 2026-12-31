# LampAdmin

LAMP サーバー（Apache・PHP・MariaDB / MySQL）を、Windows から SSH でまとめて見て、操作するツール。C# / WPF。
AWS EC2 の Amazon Linux・Ubuntu・Debian を想定している。

- サーバーに**常駐するものも、開けるポートも増やさない**。使うのは SSH だけ
- 管理ツールの鍵でできるのは、**決めた操作だけ**。シェルには入れない
- 問題は**見つけて示すまで**。設定を書き換えたり、アクセスを遮断したりはしない

![OS と脆弱性の画面](docs/images/os.png)

![アクセスログの画面](docs/images/weblog.png)

（画面のサーバーとアクセスは架空のもの）

> ⚠️ **開発中。** 実機で確かめたのは、EC2 1 台（Amazon Linux 2023）での導入・状態・セキュリティチェック・OS と脆弱性・アクセスログの表示まで。
> サービスの操作・パッケージの更新・OS の再起動と、ほかの OS は、模擬の環境でしか試していない（[docs/design.md](docs/design.md) §6）。
> **最初は、壊れても困らないサーバーで試すこと。**

## できること

| 画面 | 内容 |
|---|---|
| サービス | Apache・PHP-FPM・DB の状態、設定の検査、ディスク・メモリー・負荷。起動・停止・再起動・再読み込み、OS の再起動 |
| パッケージ | 更新の一覧。セキュリティ更新だけ、またはすべてを入れる |
| OS・脆弱性 | カーネルと OS のリリースが最新か、再起動が要るか。修正が出ているのに入っていない脆弱性（CVE）の一覧 |
| セキュリティ | OS・PHP・MariaDB のサポート期限、SSH の設定、外向きのポート、公開フォルダーの危ないファイル、証明書の期限、PHP・DB の設定、EC2 の IMDSv1 |
| アクセスログ | 期間を指定して、攻撃らしいアクセスと目立つ IP を抜き出す。CSV に保存できる |

| OS | パッケージ | 備考 |
|---|---|---|
| Amazon Linux 2023 | dnf | |
| Amazon Linux 2 | yum | 2026-06-30 にサポートが終わっているので、チェックでは「危険」と出る |
| Ubuntu / Debian | apt | CVE ごとの一覧は出せない。セキュリティ更新の件数で判断する |

## 始める

要るもの: Windows 10 / 11（x64）、サーバーに SSH で入れる管理者の鍵（EC2 のキーペアなど。パスワード無しの sudo が使えること）。

[リリース](https://github.com/mitubuchi/LampAdmin/releases)の ZIP を展開して、`LampAdmin.exe` を起動する。.NET は同梱してあるので、入れなくてよい。
コード署名が無いので、初めて起動するときに SmartScreen が止めることがある（ZIP の中の `README.txt` に手順がある）。

ソースから動かすときは、[.NET 10 SDK](https://dotnet.microsoft.com/download/dotnet/10.0) を入れて次のようにする（SDK 9 でも動くが、.NET 9 は 2026-11-10 にサポートが終わっている）。

```powershell
git clone https://github.com/mitubuchi/LampAdmin.git
cd LampAdmin
dotnet run --project src/LampAdmin.Wpf
```

起動したら、画面の「設定ヘルプ」に沿って進める。

1. **管理ツール専用の鍵を作る。** 表示される `ssh-keygen` の命令を PowerShell で実行する。パスフレーズを付けること
2. **サーバーに導入する。** キーペア（.pem）を選んでボタンを押す。初めてのサーバーでは、ホスト鍵の指紋を確かめる
3. **「サーバーを追加」で登録する**

サーバーに置くのは、専用ユーザー `lamp-ops`、道具のスクリプト 3 つ、systemd のユニット 1 つ、sudoers の 1 ファイル。
取り除くスクリプトも、「設定ヘルプ」の「手で実行する・取り除く」から保存できる。

## 守り

```
LampAdmin ── SSH（専用の鍵）──▶ lamp-ops ──▶ lamp-ctl ──sudo──▶ lamp-priv（root）
```

- 専用の鍵は `authorized_keys` の `command=…,restrict` で縛ってあり、必ず `lamp-ctl` を通る。決めた言葉と照合するだけで、受け取った文字列は実行しない
- `lamp-priv` は root で動く。**入れる前に [tools/](tools) の中身を読むことを勧める**
- `known_hosts` と一致しないサーバーには繋がない
- 停止と OS の再起動は、サーバーの名前を打ち込んで確かめる。設定の検査に通らなければ、再起動しない
- キーペア（.pem）は導入のときだけ使い、保存しない。パスフレーズも保存しない
- サーバーの一覧は `%APPDATA%\LampAdmin\servers.json` に入る。鍵やパスワードは入らない

**専用の鍵が漏れると**、サービスの停止・OS の再起動・更新の適用と、サーバーの状態や怪しいアクセスの記録を読むことはできてしまう。
セキュリティグループで、SSH を管理する場所の IP アドレスだけに絞ること。

## 限界

- **「何も出なかった」は「安全」を意味しない**
- CVE の一覧に載るのは、配布元が修正を出したものだけ
- アクセスログの判定は目安。攻撃の見逃しも、無害なものの混入もある。POST の本文はログに無いので見えない
- 攻撃らしい要求に 200 を返していても、侵入の証拠ではない
- セキュリティグループ・IAM・WordPress などアプリの穴・マルウェアは見ていない
- サポート期限の表は手書きで、古くなることがある（`src/LampAdmin.Core/SupportDates.cs`）

## 試験

```powershell
dotnet test
wsl -d Ubuntu -- bash tests/linux/run.sh
```

順番はこのとおり（`dotnet test` が書き出す導入スクリプトを、2 つ目が使う）。2 つ目は、名前空間の中で OS の道具を偽物に替えて動かすので、WSL の環境は変えない。

配布用の ZIP は `pwsh -File tools\publish.ps1` で作る（.NET 10 SDK が要る）。`artifacts\publish\` にできる。
.NET の最新の修正版を同梱するので、**.NET にセキュリティ修正が出たら作り直す**。

設計の全体と、実機で確かめた結果は [docs/design.md](docs/design.md) にある。

## ライセンス

[MIT](LICENSE)。無保証。SSH の接続に [SSH.NET](https://github.com/sshnet/SSH.NET)（MIT）を使っている。
