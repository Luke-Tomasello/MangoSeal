/*
 * MangoSeal
 * Copyright (C) 2025-2026 Luke Tomasello <luke@tomasello.com>
 *
 * This file is part of MangoSeal.
 *
 * MangoSeal is free software: you can redistribute it and/or modify it under
 * the terms of the GNU General Public License as published by the Free Software
 * Foundation, either version 3 of the License, or (at your option) any later
 * version.
 *
 * MangoSeal is distributed in the hope that it will be useful, but WITHOUT ANY
 * WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR
 * A PARTICULAR PURPOSE. See the GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License along with
 * MangoSeal. If not, see <https://www.gnu.org/licenses/>.
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

using Avalonia;
using Avalonia.Controls;
using Avalonia.Headless;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Threading;
using Avalonia.VisualTree;
using MangoSeal.Gui.ViewModels;
using Xunit;

namespace MangoSeal.Gui.Tests;

internal static class HeadlessUi
{
    public static MainWindow OpenWindow()
    {
        var window = new MainWindow();
        window.Show();
        return window;
    }

    public static MainViewModel Model(MainWindow window) => Assert.IsType<MainViewModel>(window.DataContext);

    public static T Control<T>(Window window, string name) where T : Control =>
        Assert.IsType<T>(window.FindControl<T>(name));

    public static Button Button(Window window, string label) =>
        Assert.Single(window.GetVisualDescendants().OfType<Button>(), b => Equals(b.Content, label));

    public static TextBlock Label(Window window, string text) =>
        Assert.Single(window.GetVisualDescendants().OfType<TextBlock>(), b => b.IsEffectivelyVisible && b.Text == text);

    public static string? Text(Window window, string name) => Control<TextBlock>(window, name).Text;

    public static Task<T> Modal<T>(Window owner) where T : Window =>
        WaitFor(() => owner.OwnedWindows.OfType<T>().SingleOrDefault(w => w.IsVisible), $"the {typeof(T).Name} dialog");

    public static Task<TextBlock> RenderedLabel(Window window, string text) =>
        WaitFor(() => window.GetVisualDescendants().OfType<TextBlock>()
            .FirstOrDefault(block => block.IsEffectivelyVisible && block.Text == text), $"the label {text}");

    public static async Task<T> WaitFor<T>(Func<T?> find, string description, TimeSpan? timeout = null) where T : class
    {
        var deadline = DateTime.UtcNow.Add(timeout ?? TimeSpan.FromSeconds(10));
        do
        {
            if (find() is T value)
                return value;
            await Task.Delay(15, TestContext.Current.CancellationToken);
        } while (DateTime.UtcNow < deadline);

        throw new TimeoutException($"Timed out waiting for {description}.");
    }

    public static async Task WaitFor(Func<bool> check, string description) =>
        await WaitFor(() => check() ? description : null, description);

    public static void Click(Window window, Control control, MouseButton button = MouseButton.Left,
        RawInputModifiers modifiers = RawInputModifiers.None)
    {
        var center = new Point(control.Bounds.Width / 2, control.Bounds.Height / 2);
        Point? at = control.TranslatePoint(center, window);
        Assert.NotNull(at);
        window.MouseDown(at.Value, button, modifiers);
        window.MouseUp(at.Value, button, modifiers);
    }

    public static void MenuClick(MenuItem item) =>
        item.RaiseEvent(new RoutedEventArgs(MenuItem.ClickEvent));

    public static IReadOnlyList<MenuItem> MenuItems(MainWindow window) =>
        Control<TreeView>(window, "Tree").ContextMenu!.Items.OfType<MenuItem>().ToArray();

    public static IReadOnlyList<TestRow> Rows(Window dialog) =>
        Control<ItemsControl>(dialog, "ResultsList").Items.Cast<TestRow>().ToArray();

    public static Task<Button> Finished(Window dialog, TimeSpan? timeout = null) =>
        WaitFor(() =>
        {
            var action = Control<Button>(dialog, "ActionButton");
            return action.IsEnabled && Equals(action.Content, "Close") ? action : null;
        }, $"the result of {dialog.Title}", timeout);

    public static async Task CloseResult(Window dialog)
    {
        Click(dialog, await Finished(dialog));
        await WaitFor(() => !dialog.IsVisible, $"closing {dialog.Title}");
    }

    // Closing an owner recursively closes its modals, including a waiting overwrite prompt.
    public static void Close(Window window)
    {
        if (window.IsVisible)
            window.Close();
        Dispatcher.UIThread.RunJobs();
    }
}
