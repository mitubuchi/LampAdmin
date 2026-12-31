using System.IO;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using LampAdmin.Core;
using Microsoft.Win32;

namespace LampAdmin.Wpf;

public partial class SetupHelpWindow : Window
{
    private readonly string _keyPath, _knownHostsPath;
    private readonly CancellationTokenSource _closing = new();
    private bool _running;
    private string _setup = "lamp-ops-setup.sh";

    public SetupHelpWindow(string keyPath, string knownHostsPath, ServerEntry? server)
    {
        _keyPath = keyPath; _knownHostsPath = knownHostsPath;
        InitializeComponent();
        if (server != null) { HostBox.Text = server.Host; PortBox.Text = server.Port.ToString(); }
        KeygenText.Text = $"ssh-keygen -t ed25519 -C lamp-admin -f \"{keyPath}\"";
        Activated += (_, _) => KeyState.Text = File.Exists(keyPath + ".pub") ? "✅ 鍵はもうあります: " + keyPath : "まだ鍵がありません: " + keyPath;
        Closing += (_, e) =>
        {
            if (!_running) return;
            e.Cancel = true;        // 途中で切ると、どこまで進んだか分からなくなる
            MessageBox.Show(this, "導入の途中です。終わるまで待ってください（長くても 3 分ほど）。", Title, MessageBoxButton.OK, MessageBoxImage.Information);
        };
        Closed += (_, _) => _closing.Cancel();
        Render();
    }

    private void Input_Changed(object s, TextChangedEventArgs e) => Render();

    private void Render()
    {
        if (RunText == null) return;    // 作っている途中に呼ばれる
        var host = HostBox.Text.Trim() is { Length: > 0 } h ? h : "<サーバー>";
        var to = AdminBox.Text.Trim() + "@" + host;
        var port = PortBox.Text.Trim();
        var std = port is "" or "22";
        var pem = PemBox.Text.Trim() is { Length: > 0 } k ? $"\"{k}\"" : "<EC2 のキーペア.pem>";
        SshText.Text = $"ssh {(std ? "" : $"-p {port} ")}-i {pem} {to}";
        RunText.Text = $"scp {(std ? "" : $"-P {port} ")}-i {pem} \"{_setup}\" {to}:lamp-ops-setup.sh\n" +
                       $"ssh {(std ? "" : $"-p {port} ")}-i {pem} -t {to} \"sudo bash lamp-ops-setup.sh; rm lamp-ops-setup.sh\"";
    }

    private void Pem_Click(object s, RoutedEventArgs e)
    {
        var d = new OpenFileDialog { Title = "EC2 のキーペアを選ぶ", Filter = "キーペア|*.pem|すべてのファイル|*.*" };
        if (d.ShowDialog(this) == true) PemBox.Text = d.FileName;
    }

    private async void Run_Click(object s, RoutedEventArgs e)
    {
        if (_running) return;
        var host = HostBox.Text.Trim(); var admin = AdminBox.Text.Trim(); var pem = PemBox.Text.Trim();
        var entry = new ServerEntry { Name = host, Host = host, Port = int.TryParse(PortBox.Text.Trim(), out var n) ? n : 0 };
        var bad = host == "" ? "「サーバー」を入れてください" : entry.Validate()
            ?? (!SetupRunner.IsAdminName(admin) ? "「管理者のユーザー」の形が違います"
              : !File.Exists(_keyPath + ".pub") ? "管理ツールの鍵がまだありません（手順 1）"
              : !File.Exists(pem) ? "EC2 のキーペア（.pem）を選んでください"
              : string.Equals(Path.GetFullPath(pem), Path.GetFullPath(_keyPath), StringComparison.OrdinalIgnoreCase) ? "これは管理ツールの鍵です。EC2 のキーペア（.pem）を選んでください"
              : null);
        if (bad != null) { Show("⚠ " + bad, null); return; }

        SetRunning(true);
        try
        {
            var pub = SshPublicKey.Load(_keyPath + ".pub");
            string? pass = null;
            if (SshPrivateKey.IsEncrypted(pem) && (pass = PromptWindow.Passphrase(this, pem, "EC2 のキーペア")) == null) { Show("取りやめました", null); return; }
            using var key = SetupRunner.LoadKey(pem, pass);
            if (MessageBox.Show(this, $"{admin}@{host} に入り、sudo で次のことをします。\n\n・ユーザー lamp-ops と、管理用の道具を置く（あれば新しくする）\n・管理ツールの公開鍵を登録する\n   {pub.Fingerprint}\n\nApache・PHP・DB の設定には触れません。実行しますか？",
                    Title, MessageBoxButton.OKCancel, MessageBoxImage.Question, MessageBoxResult.Cancel) != MessageBoxResult.OK) { Show("取りやめました", null); return; }

            Show("実行しています…", null);
            Task<SetupResult> Go() => Task.Run(() => SetupRunner.RunAsync(host, entry.Port, admin, key, _knownHostsPath, SetupScript.Build(pub), _closing.Token));
            SetupResult r;
            try { r = await Go(); }
            catch (HostKeyRejectedException ex) when (ex.CanRemember)
            {
                if (MessageBox.Show(this, $"{host} に繋ぐのは初めてです。ホスト鍵の指紋は次のとおりです。\n\n{ex.KeyType}\n{ex.Fingerprint}\n\nEC2 のコンソールの「システムログを取得」に出る指紋と同じなら、本物のサーバーです。この鍵を覚えて続けますか？",
                        Title, MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No) != MessageBoxResult.Yes) { Show("取りやめました。サーバーには何もしていません", null); return; }
                SshConnector.Remember(_knownHostsPath, host, entry.Port, ex);
                r = await Go();
            }
            Show(r.Ok ? "✅ 完了しました。一覧に無ければ手順 3 で登録し、「再取得」で確かめてください" : "🔴 最後まで通りませんでした。下の内容を確かめてください", r.Output);
        }
        catch (OperationCanceledException) { Show("取りやめました", null); }
        catch (Exception ex) { Show("🔴 " + ex.Message, null); }
        finally { SetRunning(false); }
    }

    private void SetRunning(bool on)
    {
        _running = on;
        Inputs.IsEnabled = PemRow.IsEnabled = RunButton.IsEnabled = !on;
    }

    private void Show(string state, string? output)
    {
        RunState.Text = state;
        RunOutput.Text = output ?? "";
        RunOutput.Visibility = string.IsNullOrEmpty(output) ? Visibility.Collapsed : Visibility.Visible;
        RunOutput.ScrollToEnd();
    }

    private void Save_Click(object s, RoutedEventArgs e)
    {
        try
        {
            if (SaveAs("lamp-ops-setup.sh", SetupScript.Build(SshPublicKey.Load(_keyPath + ".pub"))) is { } p) { _setup = p; Render(); }
        }
        catch (Exception ex) { MessageBox.Show(this, "公開鍵を読めません（手順 1）: " + ex.Message, Title, MessageBoxButton.OK, MessageBoxImage.Warning); }
    }

    private void SaveRemove_Click(object s, RoutedEventArgs e)
    {
        try { SaveAs("lamp-ops-remove.sh", SetupScript.BuildRemoval()); }
        catch (Exception ex) { MessageBox.Show(this, ex.Message, Title, MessageBoxButton.OK, MessageBoxImage.Warning); }
    }

    private string? SaveAs(string name, string text)
    {
        var d = new SaveFileDialog { FileName = name, Filter = "シェルスクリプト|*.sh" };
        if (d.ShowDialog(this) != true) return null;
        File.WriteAllText(d.FileName, text, new UTF8Encoding(false));   // LF・BOM 無し
        SavedText.Text = "保存した: " + d.FileName;
        return d.FileName;
    }
}
