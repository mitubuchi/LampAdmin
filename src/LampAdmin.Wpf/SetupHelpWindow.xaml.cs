using System.IO;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using LampAdmin.Core;
using Microsoft.Win32;

namespace LampAdmin.Wpf;

public partial class SetupHelpWindow : Window
{
    private readonly string _keyPath;
    private string _setup = "lamp-ops-setup.sh";

    public SetupHelpWindow(string keyPath, ServerEntry? server)
    {
        _keyPath = keyPath;
        InitializeComponent();
        if (server != null) { HostBox.Text = server.Host; PortBox.Text = server.Port.ToString(); }
        KeygenText.Text = $"ssh-keygen -t ed25519 -C lamp-admin -f \"{keyPath}\"";
        Activated += (_, _) => KeyState.Text = File.Exists(keyPath + ".pub") ? "✅ 鍵はもうあります: " + keyPath : "まだ鍵がありません: " + keyPath;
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
        SshText.Text = $"ssh {(std ? "" : $"-p {port} ")}-i <EC2 のキーペア.pem> {to}";
        RunText.Text = $"scp {(std ? "" : $"-P {port} ")}-i <EC2 のキーペア.pem> \"{_setup}\" {to}:lamp-ops-setup.sh\n" +
                       $"ssh {(std ? "" : $"-p {port} ")}-i <EC2 のキーペア.pem> -t {to} \"sudo bash lamp-ops-setup.sh; rm lamp-ops-setup.sh\"";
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
