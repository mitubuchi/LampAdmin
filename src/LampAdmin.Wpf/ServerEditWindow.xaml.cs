using System.Windows;
using LampAdmin.Core;

namespace LampAdmin.Wpf;

public partial class ServerEditWindow : Window
{
    private readonly List<string> _taken;
    private ServerEntry? _result;

    private ServerEditWindow(ServerEntry? e, List<string> taken)
    {
        InitializeComponent();
        _taken = taken;
        NameBox.Text = e?.Name ?? ""; HostBox.Text = e?.Host ?? ""; PortBox.Text = (e?.Port ?? 22).ToString(); UrlsBox.Text = string.Join("\n", e?.Urls ?? []);
        Loaded += (_, _) => NameBox.Focus();
    }

    private void Ok_Click(object s, RoutedEventArgs e)
    {
        var entry = new ServerEntry
        {
            Name = NameBox.Text.Trim(), Host = HostBox.Text.Trim(), Port = int.TryParse(PortBox.Text.Trim(), out var p) ? p : 0,
            Urls = UrlsBox.Text.Split('\n').Select(u => u.Trim()).Where(u => u != "").ToList()
        };
        ErrorText.Text = entry.Validate() ?? (_taken.Contains(entry.Name) ? "同じ名前のサーバーがあります" : "");
        if (ErrorText.Text != "") return;
        _result = entry;
        DialogResult = true;
    }

    public static ServerEntry? Ask(Window owner, ServerEntry? e, List<string> taken)
    {
        var w = new ServerEditWindow(e, taken) { Owner = owner };
        return w.ShowDialog() == true ? w._result : null;
    }
}
