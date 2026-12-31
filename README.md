# LampAdmin

EC2 などの LAMP サーバー（Apache・PHP・MariaDB / MySQL）を、Windows から SSH でまとめて管理する WPF のツール。

- **状態**: Apache・PHP-FPM・DB の稼働、設定の検査、サイトの応答、ディスク・メモリー・負荷
- **パッケージ**: 更新の一覧、セキュリティ更新だけ／すべての更新
- **OS・脆弱性**: カーネル・OS のリリースが最新か、再起動が要るか、修正が出ているのに入っていない脆弱性（CVE）の一覧（Amazon Linux のみ）
- **セキュリティチェック**: OS・PHP・MariaDB の期限、SSH、外向きのポート、公開フォルダーの危ないファイル、証明書、PHP・DB の設定、IMDSv1
- **アクセスログ**: 期間を指定して、攻撃らしいアクセスと目立つ IP を抜き出し、CSV に保存
- **操作**: サービスの起動・停止・再起動・再読み込み、OS の再起動

| OS | パッケージ | 備考 |
|---|---|---|
| Amazon Linux 2023 | dnf | 更新は `--releasever=latest` で入れる |
| Amazon Linux 2 | yum | **2026-06-30 にサポート終了**。チェックでは「危険」と出す |
| Ubuntu / Debian | apt | |

⚠️ **実機で確かめたのは、EC2 1 台（Amazon Linux 2023）での導入・状態・セキュリティチェック・OS と脆弱性・アクセスログまで**（2026-12-31）。更新・再起動などの操作はまだ（`docs/design.md` §6）。

## 使い始める

```powershell
dotnet run --project src/LampAdmin.Wpf
```

画面の「設定ヘルプ」に、鍵の作り方・サーバーの用意・登録の順で書いてある。
サーバーの用意は、EC2 のキーペア（.pem）を選んで「サーバーに導入する」を押すだけ。
サーバーの一覧は `%APPDATA%\LampAdmin\servers.json` に入る（鍵やパスワードは入らない）。

## 試験

```powershell
dotnet test
wsl -d Ubuntu -- bash tests/linux/run.sh
```

順番はこのとおり（`dotnet test` が書き出す導入スクリプトを、2 つ目が使う）。
