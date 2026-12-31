using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;

namespace LampAdmin.Wpf;

/// <summary>1 つだけ聞く窓（パスフレーズ・名前の打ち込み）。既定のボタンは操作ごとに変える</summary>
public sealed class PromptWindow : Window
{
    private readonly StackPanel _panel = new() { Margin = new(16) };
    private readonly Button _ok = new() { Content = "OK" };
    private readonly Button _cancel = new() { Content = "やめる", IsCancel = true, Margin = new(0) };

    private PromptWindow(Window owner, string title, string text, Control input)
    {
        Owner = owner; Title = title; Width = 540; SizeToContent = SizeToContent.Height; ResizeMode = ResizeMode.NoResize;
        WindowStartupLocation = WindowStartupLocation.CenterOwner; FontFamily = new FontFamily("Yu Gothic UI"); FontSize = 13;
        _panel.Children.Add(new TextBlock { Text = text, TextWrapping = TextWrapping.Wrap, Margin = new(0, 0, 0, 12) });
        _panel.Children.Add(input);
        _panel.Children.Add(new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right, Margin = new(0, 16, 0, 0), Children = { _ok, _cancel } });
        _ok.Click += (_, _) => DialogResult = true;
        Content = _panel;
        Loaded += (_, _) => input.Focus();
    }

    /// <summary>入力はどこにも保存しない。やめたら null</summary>
    public static string? Passphrase(Window owner, string keyPath, string title = "管理ツールの鍵")
    {
        var box = new PasswordBox();
        var w = new PromptWindow(owner, title, $"サーバーに繋ぐために、鍵のパスフレーズを入力してください。\n{Path.GetFullPath(keyPath)}", box);
        w._ok.IsDefault = true;
        return w.ShowDialog() == true ? box.Password : null;
    }

    public static bool Typed(Window owner, string title, string text, string expected)
    {
        var box = new TextBox();
        var w = new PromptWindow(owner, title, text + $"\n\n続けるには、サーバーの名前「{expected}」を入力してください。", box);
        w._ok.Content = title; w._ok.IsEnabled = false; w._cancel.IsDefault = true;
        box.TextChanged += (_, _) => w._ok.IsEnabled = box.Text.Trim() == expected.Trim();
        return w.ShowDialog() == true;
    }
}
