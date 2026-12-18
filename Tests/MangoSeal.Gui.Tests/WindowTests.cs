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

using System.Diagnostics;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Presenters;
using Avalonia.Headless;
using Avalonia.Headless.XUnit;
using Avalonia.Input;
using Avalonia.Media;
using Avalonia.VisualTree;
using MangoSeal.Core;
using MangoSeal.Gui.ViewModels;
using Xunit;
using static MangoSeal.Gui.Tests.HeadlessUi;
using static MangoSeal.Gui.Tests.ViewModelTests;

namespace MangoSeal.Gui.Tests;

public sealed class WindowTests
{
    [AvaloniaFact]
    public async Task MenuShortcutsAndToolbarShareTheVaultActions()
    {
        using var vaults = new VaultFixture();
        string path = vaults.Seal("Contracts");
        var window = OpenWindow();
        try
        {
            var model = Model(window);
            var tree = Control<TreeView>(window, "Tree");
            var input = Control<TextBox>(window, "FindInput");
            var check = Control<SplitButton>(window, "CheckTool");
            var export = Control<Button>(window, "ExportTool");
            var close = Control<MenuItem>(window, "FileClose");

            Assert.Equal("MangoSeal", window.Title);
            Assert.True(Control<Button>(window, "OpenTool").IsEnabled);
            Assert.Null(window.FindControl<Button>("SealTool"));
            var vaultMenu = Control<MenuItem>(window, "VaultMenu");
            Assert.Equal(
                ["_Quick Integrity Check", "_Full Integrity Check", "_Export…", "Change _Password…", "_Unseal in Place…"],
                vaultMenu.Items.OfType<MenuItem>().Select(item => item.Header as string));
            Assert.True(Control<MenuItem>(window, "FileSeal").IsEnabled);
            Assert.False(Control<MenuItem>(window, "VaultUnseal").IsEnabled);
            Assert.False(close.IsEnabled);
            Assert.False(check.IsEnabled);
            Assert.False(export.IsEnabled);
            Assert.False(input.IsEffectivelyVisible);

            var picker = new PickerStub();
            picker.Choose(path);
            PressShortcut(window, PhysicalKey.O);
            var unlock = await Modal<DomainUnlockDialog>(window);
            await EnterPassword(unlock, vaults.Password);
            await WaitFor(() => window.Title == "Contracts — MangoSeal", "the vault window title");
            Assert.True(close.IsEnabled);
            Assert.True(check.IsEnabled);
            Assert.True(export.IsEnabled);
            Assert.True(input.IsEffectivelyVisible);

            PressShortcut(window, PhysicalKey.F);
            Assert.True(input.IsFocused);
            MenuClick(Control<MenuItem>(window, "EditSelectAll"));
            Assert.NotEmpty(tree.SelectedItems);
            MenuClick(Control<MenuItem>(window, "EditClearSelection"));
            Assert.Empty(tree.SelectedItems);

            Click(window, check);
            var quickCheck = await Modal<TestDialog>(window);
            Assert.Equal("Quick integrity check", quickCheck.Title);
            await CloseResult(quickCheck);

            var dropdown = Assert.Single(check.GetVisualDescendants().OfType<Button>(),
                button => button.Name == "PART_SecondaryButton");
            var checks = Assert.IsType<MenuFlyout>(check.Flyout);
            Click(window, dropdown);
            await WaitFor(() => checks.IsOpen, "the Check dropdown");
            MenuClick(Assert.Single(checks.Items.OfType<MenuItem>(), item => Equals(item.Header, "Full Integrity Check")));
            checks.Hide();
            var fullCheck = await Modal<TestDialog>(window);
            Assert.Equal("Full integrity check", fullCheck.Title);
            await CloseResult(fullCheck);

            MenuClick(Control<MenuItem>(window, "HelpAbout"));
            var about = await Modal<AboutDialog>(window);
            Assert.Equal("About MangoSeal", about.Title);
            Assert.NotNull(Control<Image>(about, "AboutIcon").Source);
            Assert.StartsWith("Version ", Text(about, "VersionLabel"));
            string? details = Control<SelectableTextBlock>(about, "ProductDetails").Text;
            Assert.Contains("Author: Luke Tomasello", details);
            Assert.Contains("Email: luke@tomasello.com", details);
            Assert.Contains("Created: July 2025", details);
            Assert.Contains("GNU GPL v3 or later", details);
            string? credits = Control<SelectableTextBlock>(about, "ThirdPartyDetails").Text;
            Assert.Contains("Isopoh.Cryptography.Argon2", credits);
            Assert.Contains("Michael Heyman", credits);
            Assert.Contains("Avalonia UI", credits);
            Assert.Contains("THIRD-PARTY-NOTICES.md", credits);
            Assert.DoesNotContain("SharpZipLib", credits);
            Click(about, Button(about, "OK"));

            var session = Assert.Single(model.SessionsFor([]));
            PressShortcut(window, PhysicalKey.W);
            Assert.True(window.IsVisible);
            Assert.Equal("MangoSeal", window.Title);
            Assert.False(input.IsEffectivelyVisible);
            Assert.Throws<ObjectDisposedException>(() => session.Find("root"));
        }
        finally { Close(window); }
    }

    [AvaloniaFact]
    public async Task HelpMenuUsesTheMangoWriterOrderAndOpensTheDesktopHelp()
    {
        var window = OpenWindow();
        try
        {
            var menu = Control<MenuItem>(window, "HelpMenu");
            Assert.Equal(
                ["_Tutorial…", "_What's New…", "_Commandline…", null, "_Support MangoSeal…", null, "_About"],
                menu.Items.Select(item => (item as MenuItem)?.Header as string));
            Assert.Equal(2, menu.Items.OfType<Separator>().Count());

            await CloseHelp(await OpenHelp("HelpTutorial", "MangoSeal Tutorial", "Open Vaults"));
            await CloseHelp(await OpenHelp("HelpWhatsNew", "What's New", "glob patterns"));

            var commandline = await OpenHelp("HelpCommandline", "Command-line Options", "<path-or-glob>");
            string? usage = Control<SelectableTextBlock>(commandline, "HelpText").Text;
            Assert.StartsWith(OperatingSystem.IsWindows() ? "MangoSeal.Gui.exe " : "MangoSeal.Gui ", usage);
            Assert.DoesNotContain(@".\MangoSeal", usage);
            Assert.DoesNotContain("./MangoSeal", usage);
            Assert.Contains("Documents*", usage);
            Assert.Contains("--password <value>", usage);
            Assert.Contains("only in a trusted environment", usage);
            Assert.Contains("shell history can reveal the password", usage);
            await CloseHelp(commandline);

            var support = await OpenHelp("HelpSupport", "Support MangoSeal", "free and open source");
            var koFi = Control<HyperlinkButton>(support, "KoFiLink");
            var sponsors = Control<HyperlinkButton>(support, "SponsorsLink");
            Assert.True(koFi.IsEffectivelyVisible);
            Assert.Equal(new Uri("https://ko-fi.com/luketomasello"), koFi.NavigateUri);
            Assert.Equal(new Uri("https://github.com/sponsors/Luke-Tomasello"), sponsors.NavigateUri);
            await CloseHelp(support);

            async Task<HelpDialog> OpenHelp(string action, string title, string expectedText)
            {
                MenuClick(Control<MenuItem>(window, action));
                var dialog = await Modal<HelpDialog>(window);
                Assert.Equal(title, dialog.Title);
                Assert.Contains(expectedText, Control<SelectableTextBlock>(dialog, "HelpText").Text);
                return dialog;
            }

            async Task CloseHelp(HelpDialog dialog)
            {
                Click(dialog, Button(dialog, "Close"));
                await WaitFor(() => !dialog.IsVisible, $"closing {dialog.Title}");
            }
        }
        finally { Close(window); }
    }

    private static void PressShortcut(Window window, PhysicalKey key)
    {
        window.KeyPressQwerty(key, RawInputModifiers.Control);
        window.KeyReleaseQwerty(key, RawInputModifiers.Control);
    }

    [AvaloniaFact]
    public async Task FindKeysAndButtonsWrapAcrossVaults()
    {
        using var vaults = new VaultFixture();
        using var first = vaults.Open(vaults.Seal("First"));
        using var second = vaults.Open(vaults.Seal("Second"));
        var window = OpenWindow();
        try
        {
            var model = Model(window);
            model.OpenDomain([first, second]);
            var input = Control<TextBox>(window, "FindInput");
            var tree = Control<TreeView>(window, "Tree");
            var firstFile = ViewModelTests.Child(model.Roots[0], "root.txt");
            var secondFile = ViewModelTests.Child(model.Roots[1], "root.txt");

            await RenderedLabel(window, "First/");
            Assert.True(input.Focus());
            window.KeyTextInput("oOt.Tx");
            Assert.Equal("2 matches", Text(window, "FindCount"));
            Assert.Null(tree.SelectedItem);

            PressFindEnter(window);
            Assert.Same(firstFile, tree.SelectedItem);
            Assert.Equal("First › root.txt", Text(window, "Breadcrumb"));
            Assert.Equal("1 of 2", Text(window, "FindCount"));

            PressFindEnter(window);
            Assert.Same(secondFile, tree.SelectedItem);
            Assert.Equal("Second › root.txt", Text(window, "Breadcrumb"));
            Assert.Equal("2 of 2", Text(window, "FindCount"));

            PressFindEnter(window);
            Assert.Same(firstFile, tree.SelectedItem);
            Assert.Equal("1 of 2", Text(window, "FindCount"));

            PressFindEnter(window, previous: true);
            Assert.Same(secondFile, tree.SelectedItem);
            Click(window, Control<Button>(window, "FindNext"));
            Assert.Same(firstFile, tree.SelectedItem);
            Click(window, Control<Button>(window, "FindPrev"));
            Assert.Same(secondFile, tree.SelectedItem);
            Assert.Equal("1 file selected", model.SelectionText);
        }
        finally { Close(window); }
    }

    [AvaloniaFact]
    public async Task BreadcrumbCountsSelectedVaultsAndReturnsToTheSinglePath()
    {
        using var vaults = new VaultFixture();
        using var first = vaults.Open(vaults.Seal("First", empty: true));
        using var second = vaults.Open(vaults.Seal("Second", empty: true));
        using var third = vaults.Open(vaults.Seal("Third", empty: true));
        var window = OpenWindow();
        try
        {
            Model(window).OpenDomain([first, second, third]);
            var firstRow = await RenderedLabel(window, "First/");
            var secondRow = await RenderedLabel(window, "Second/");
            var thirdRow = await RenderedLabel(window, "Third/");

            Click(window, firstRow);
            Click(window, secondRow, modifiers: RawInputModifiers.Control);
            Click(window, thirdRow, modifiers: RawInputModifiers.Control);
            var breadcrumb = Control<TextBlock>(window, "Breadcrumb");
            Assert.Equal("3 vaults selected", breadcrumb.Text);
            Assert.Equal(string.Join(Environment.NewLine, new[]
            {
                "3 vaults", first.SealedRoot, second.SealedRoot, third.SealedRoot,
            }), ToolTip.GetTip(breadcrumb));
            Assert.Equal("3 vaults — MangoSeal", window.Title);

            Click(window, thirdRow);
            Assert.Equal("Third", breadcrumb.Text);
            Assert.Equal($"Third{Environment.NewLine}{third.SealedRoot}", ToolTip.GetTip(breadcrumb));
        }
        finally { Close(window); }
    }

    [AvaloniaFact]
    public async Task BreadcrumbAndFindCountFollowTreeNavigation()
    {
        using var vaults = new VaultFixture();
        using var session = vaults.Open(vaults.Seal("Sample"));
        var window = OpenWindow();
        try
        {
            Model(window).OpenDomain([session]);
            var documents = await RenderedLabel(window, "Documents/");
            var input = Control<TextBox>(window, "FindInput");
            input.Text = "root";
            Click(window, documents);

            Assert.Equal("Sample › Documents", Text(window, "Breadcrumb"));
            Assert.Equal("1 match", Text(window, "FindCount"));

            window.KeyPressQwerty(PhysicalKey.ArrowDown, RawInputModifiers.None);
            window.KeyReleaseQwerty(PhysicalKey.ArrowDown, RawInputModifiers.None);
            await RenderedLabel(window, "Sample › root.txt");
            Assert.Equal("1 of 1", Text(window, "FindCount"));
            Assert.Equal($"Sample › root.txt{Environment.NewLine}{session.SealedRoot}",
                ToolTip.GetTip(Control<TextBlock>(window, "Breadcrumb")));

            Click(window, documents);
            Assert.Equal("Sample › Documents", Text(window, "Breadcrumb"));
            Assert.Equal("1 match", Text(window, "FindCount"));

            input.Clear();
            Assert.Equal("Sample › Documents", Text(window, "Breadcrumb"));
            Assert.Equal(string.Empty, Text(window, "FindCount"));
        }
        finally { Close(window); }
    }

    [AvaloniaFact]
    public async Task FindRevealsAndScrollsToADeepMatchInACollapsedVault()
    {
        using var vaults = new VaultFixture();
        using var first = vaults.Open(vaults.Seal("First"));
        using var second = vaults.Open(vaults.Seal("Second"));
        using var third = vaults.Open(vaults.Seal("Third"));
        var window = OpenWindow();
        try
        {
            window.Height = window.MinHeight;
            var model = Model(window);
            model.OpenDomain([first, second, third]);
            var tree = Control<TreeView>(window, "Tree");

            // Open the earlier vaults to put the final match below the viewport.
            await RenderedLabel(window, "Second/");
            foreach (VaultNode root in model.Roots.Take(2))
            {
                var documents = ViewModelTests.Child(root, "Documents");
                ViewModelTests.Child(documents, "Sub").IsExpanded = true;
                documents.IsExpanded = true;
                Assert.IsType<TreeViewItem>(tree.TreeContainerFromItem(root)).IsExpanded = true;
            }
            tree.UpdateLayout();

            var lastRoot = model.Roots[2];
            var lastDocuments = ViewModelTests.Child(lastRoot, "Documents");
            var lastSubfolder = ViewModelTests.Child(lastDocuments, "Sub");
            var target = ViewModelTests.Child(lastSubfolder, "f.txt");
            Assert.False(Assert.IsType<TreeViewItem>(tree.TreeContainerFromItem(lastRoot)).IsExpanded);
            Assert.Null(tree.TreeContainerFromItem(target));

            var scroll = Assert.Single(tree.GetVisualDescendants().OfType<ScrollViewer>());
            Assert.Equal(0, scroll.Offset.Y);
            Control<TextBox>(window, "FindInput").Text = "F.TXT";
            Assert.Equal("3 matches", Text(window, "FindCount"));
            PressFindEnter(window, previous: true);

            Assert.Same(target, tree.SelectedItem);
            foreach (VaultNode ancestor in new[] { lastRoot, lastDocuments, lastSubfolder })
            {
                Assert.True(ancestor.IsExpanded);
                Assert.True(Assert.IsType<TreeViewItem>(tree.TreeContainerFromItem(ancestor)).IsExpanded);
            }
            var row = Assert.IsType<TreeViewItem>(tree.TreeContainerFromItem(target));
            Assert.True(row.IsEffectivelyVisible);
            Assert.True(row.IsSelected);
            var presenter = Assert.Single(scroll.GetVisualDescendants().OfType<ScrollContentPresenter>());
            await WaitFor(() => scroll.Offset.Y > 0 && row.TranslatePoint(default, presenter) is Point top &&
                top.Y >= -1 && top.Y + row.Bounds.Height <= presenter.Bounds.Height + 1,
                "the selected search result to scroll into view");
            Assert.StartsWith("f.txt · ", model.DetailText);
            Assert.Equal("Third › Documents › Sub › f.txt", Text(window, "Breadcrumb"));
            Assert.Equal("3 of 3", Text(window, "FindCount"));
        }
        finally { Close(window); }
    }

    [AvaloniaFact]
    public async Task FindWithEmptyAndUnmatchedQueriesLeavesTheSelectionAlone()
    {
        using var vaults = new VaultFixture();
        using var session = vaults.Open(vaults.Seal("Sample"));
        var window = OpenWindow();
        try
        {
            var panel = Control<Grid>(window, "FindPanel");
            Assert.False(panel.IsEffectivelyVisible);
            var model = Model(window);
            model.OpenDomain([session]);
            var rootFile = ViewModelTests.Child(Assert.Single(model.Roots), "root.txt");
            var tree = Control<TreeView>(window, "Tree");
            await RenderedLabel(window, "root.txt");
            tree.SelectedItem = rootFile;

            Assert.True(panel.IsEffectivelyVisible);
            var input = Control<TextBox>(window, "FindInput");
            var next = Control<Button>(window, "FindNext");
            var prev = Control<Button>(window, "FindPrev");
            input.Text = "unlisted";
            Assert.Equal("No matches", Text(window, "FindCount"));
            Assert.False(next.IsEnabled);
            Assert.False(prev.IsEnabled);
            PressFindEnter(window);
            Assert.Same(rootFile, tree.SelectedItem);

            input.Clear();
            Assert.Equal(string.Empty, Text(window, "FindCount"));
            Assert.Same(rootFile, tree.SelectedItem);

            input.Text = "sub";
            Assert.Equal("1 match", Text(window, "FindCount"));
            Assert.True(next.IsEnabled);
            Assert.True(prev.IsEnabled);
            Assert.Same(rootFile, tree.SelectedItem);

            MenuClick(Control<MenuItem>(window, "FileClose"));
            Assert.False(panel.IsEffectivelyVisible);
            Assert.True(string.IsNullOrEmpty(input.Text));
            Assert.Equal(string.Empty, Text(window, "FindCount"));
        }
        finally { Close(window); }
    }

    private static void PressFindEnter(MainWindow window, bool previous = false)
    {
        Assert.True(Control<TextBox>(window, "FindInput").Focus());
        var modifiers = previous ? RawInputModifiers.Shift : RawInputModifiers.None;
        window.KeyPressQwerty(PhysicalKey.Enter, modifiers);
        window.KeyReleaseQwerty(PhysicalKey.Enter, modifiers);
    }

    [AvaloniaFact]
    public async Task RealTreeRendersGlyphsStatusAndDamagedRows()
    {
        using var vaults = new VaultFixture();
        using var session = vaults.Open(vaults.SealWithDamagedBranch("Sample"));
        var window = OpenWindow();
        try
        {
            var model = Model(window);
            var inactive = Control<Border>(window, "StatusBar");
            Assert.False(inactive.IsEffectivelyVisible);
            Assert.False(Control<MenuItem>(window, "FileClose").IsEnabled);

            model.OpenDomain([session]);
            var documents = await RenderedLabel(window, "Documents/");
            var file = await RenderedLabel(window, "root.txt");
            Assert.True(inactive.IsEffectivelyVisible);
            Label(window, session.SealedRoot);
            Assert.True(Control<TreeView>(window, "Tree").GetRealizedContainers().OfType<TreeViewItem>()
                .Single(row => ReferenceEquals(row.DataContext, model.Roots[0])).IsExpanded);
            var folderGlyph = Assert.Single(documents.GetVisualParent()!.GetVisualChildren()
                .OfType<PathIcon>(), icon => icon.IsEffectivelyVisible);
            var fileGlyph = Assert.Single(file.GetVisualParent()!.GetVisualChildren()
                .OfType<PathIcon>(), icon => icon.IsEffectivelyVisible);
            Assert.NotNull(folderGlyph.Data);
            Assert.NotNull(fileGlyph.Data);
            Assert.NotSame(folderGlyph.Data, fileGlyph.Data);

            Click(window, documents);
            var detail = await RenderedLabel(window, "Documents · 2 folders, 2 files · 2.3 KB sealed");
            Label(window, "1 folder selected");
            Assert.Equal("2,363 bytes", ToolTip.GetTip(detail));

            Click(window, file, modifiers: RawInputModifiers.Control);
            await RenderedLabel(window, "1 folder and 1 file selected");
            Assert.Empty(model.DetailText);
            Assert.Empty(model.DetailTooltip);

            var docsRow = documents.FindAncestorOfType<TreeViewItem>();
            Assert.NotNull(docsRow);
            docsRow.IsExpanded = true;
            await RenderedLabel(window, "(damaged — subfolder catalog missing)");

            MenuClick(Control<MenuItem>(window, "FileClose"));
            Assert.False(inactive.IsEffectivelyVisible);
            Assert.Throws<ObjectDisposedException>(() => session.Find("root"));
        }
        finally { Close(window); }
    }

    [AvaloniaFact]
    public async Task PickerUnlockRetriesByVaultAndHandsOffTheDomainOnlyWhenComplete()
    {
        using var vaults = new VaultFixture();
        using var previous = vaults.Open(vaults.Seal("Previous", empty: true));
        string otherPassword = Guid.NewGuid().ToString("N");
        string firstPath = vaults.Seal("First", empty: true);
        string secondPath = vaults.Seal("Second", empty: true, password: otherPassword);
        var window = OpenWindow();
        try
        {
            var model = Model(window);
            model.OpenDomain([previous]);
            var find = Control<TextBox>(window, "FindInput");
            find.Text = "prev";
            Assert.Equal("1 match", Text(window, "FindCount"));
            var picker = new PickerStub();
            picker.Choose(firstPath, secondPath);
            Click(window, Control<Button>(window, "OpenTool"));
            var dialog = await Modal<DomainUnlockDialog>(window);
            Assert.True(Assert.Single(picker.Requests).AllowMultiple);
            Assert.Equal("Unlock 2 vaults", Text(dialog, "Heading"));
            var password = Control<TextBox>(dialog, "PasswordInput");
            Assert.NotEqual(default, password.PasswordChar);
            var rows = Control<ItemsControl>(dialog, "VaultList").Items.Cast<VaultRow>().ToArray();

            await EnterPassword(dialog, vaults.Password);
            await WaitFor(() => rows[1].Status == "Wrong password", "the per-vault retry status");
            Assert.Equal("Unlocked ✓", rows[0].Status);
            Assert.StartsWith("1 of 2 unlocked.", Text(dialog, "StatusText"));
            Assert.Same(previous, Assert.Single(model.SessionsFor([])));
            Assert.Equal("prev", find.Text);
            Assert.Equal("1 match", Text(window, "FindCount"));
            Assert.True(string.IsNullOrEmpty(password.Text));
            var unlockedFirst = rows[0].Session;

            await EnterPassword(dialog, otherPassword);
            await WaitFor(() => model.Roots.Count == 2, "the replacement vault domain");
            var opened = model.SessionsFor([]);
            Assert.Same(unlockedFirst, opened[0]);
            Assert.Equal(new[] { "First", "Second" }, opened.Select(s => s.Name));
            Assert.False(dialog.IsVisible);
            await WaitFor(() => window.Title == "2 vaults — MangoSeal", "the title of the new domain");
            Assert.True(string.IsNullOrEmpty(find.Text));
            Assert.Equal(string.Empty, Text(window, "FindCount"));
            Assert.DoesNotContain(window.GetVisualDescendants().OfType<TextBlock>(),
                block => block.IsEffectivelyVisible && block.Text == firstPath);
            Assert.Throws<ObjectDisposedException>(() => previous.Find("anything"));

            Close(window);
            Assert.All(opened, session => Assert.Throws<ObjectDisposedException>(() => session.Find("anything")));
        }
        finally { Close(window); }
    }

    [AvaloniaFact]
    public async Task CancellingAnIncompleteUnlockDisposesItsSessionsAndKeepsTheActiveVault()
    {
        using var vaults = new VaultFixture();
        using var previous = vaults.Open(vaults.Seal("Previous", empty: true));
        string firstPath = vaults.Seal("First", empty: true);
        string secondPath = vaults.Seal("Second", empty: true, password: Guid.NewGuid().ToString("N"));
        var window = OpenWindow();
        try
        {
            Model(window).OpenDomain([previous]);
            var picker = new PickerStub();
            picker.Choose(firstPath, secondPath);
            Click(window, Control<Button>(window, "OpenTool"));
            var dialog = await Modal<DomainUnlockDialog>(window);
            await EnterPassword(dialog, vaults.Password);
            await WaitFor(() => Text(dialog, "StatusText")?.StartsWith("1 of 2 unlocked.") == true, "the partial unlock");
            var partial = Control<ItemsControl>(dialog, "VaultList").Items.Cast<VaultRow>().First();
            var abandoned = Assert.IsType<VaultSession>(partial.Session);

            Click(dialog, Button(dialog, "Cancel"));
            await WaitFor(() => !dialog.IsVisible, "closing the unlock dialog");
            Assert.Null(partial.Session);
            Assert.Throws<ObjectDisposedException>(() => abandoned.Find("anything"));
            Assert.Same(previous, Assert.Single(Model(window).SessionsFor([])));
            Assert.Empty(previous.Find("anything"));
        }
        finally { Close(window); }
    }

    internal static async Task EnterPassword(DomainUnlockDialog dialog, string value)
    {
        var password = Control<TextBox>(dialog, "PasswordInput");
        await WaitFor(() => password.IsEnabled && password.IsEffectivelyVisible, "the password field");
        Assert.True(password.Focus());
        dialog.KeyTextInput(value);
        Assert.Equal(value.Length, password.Text?.Length);
        Click(dialog, Control<Button>(dialog, "UnlockButton"));
        Assert.True(string.IsNullOrEmpty(password.Text));
    }

    [AvaloniaFact]
    public async Task IntegrityCompletionReplacesTheNoticeAndRestoresTheLiveSelection()
    {
        using var vaults = new VaultFixture();
        using var session = vaults.Open(vaults.Seal("Sample"));
        var window = OpenWindow();
        try
        {
            var model = Model(window);
            model.OpenDomain([session]);
            var documents = await RenderedLabel(window, "Documents/");
            var rootFile = await RenderedLabel(window, "root.txt");
            var left = Control<TextBlock>(window, "StatusLeft");
            var selectionColor = Assert.IsAssignableFrom<ISolidColorBrush>(left.Foreground).Color;
            var tree = Control<TreeView>(window, "Tree");
            var menu = tree.ContextMenu!;

            Click(window, documents);
            var quick = await OpenCheck("Quick integrity check");
            Assert.Equal("1 folder selected", left.Text);
            await CloseResult(quick);
            await WaitFor(() => left.Text?.StartsWith("Quick check passed · ") == true,
                "the quick check status message");
            Assert.Contains("notice-success", left.Classes);
            Assert.NotEqual(selectionColor, Assert.IsAssignableFrom<ISolidColorBrush>(left.Foreground).Color);

            await Task.Delay(TimeSpan.FromSeconds(2.5), TestContext.Current.CancellationToken);
            var full = await OpenCheck("Full integrity check");
            full.Close();
            await WaitFor(() => left.Text?.StartsWith("Integrity verified · ") == true,
                "the replacement integrity status message");
            var shown = Stopwatch.StartNew();
            string? message = left.Text;

            Click(window, rootFile);
            Assert.Equal("1 file selected", model.SelectionText);
            Assert.StartsWith("root.txt", model.DetailText);
            Assert.Equal(message, left.Text);

            await WaitFor(() => left.Text == "1 file selected", "the live selection after the message expires");
            Assert.True(shown.Elapsed >= TimeSpan.FromSeconds(4.5), "The prior notice expired the replacement early.");
            Assert.DoesNotContain("notice-success", left.Classes);
            Assert.Equal(selectionColor, Assert.IsAssignableFrom<ISolidColorBrush>(left.Foreground).Color);

            async Task<TestDialog> OpenCheck(string header)
            {
                menu.Open(tree);
                MenuClick(MenuItems(window).Single(item => Equals(item.Header, header)));
                menu.Close();
                var dialog = await Modal<TestDialog>(window);
                await Finished(dialog);
                return dialog;
            }
        }
        finally { Close(window); }
    }

    [AvaloniaFact]
    public async Task SelectedFileUsesQuickAndFullChecksAndNamesTheFailure()
    {
        using var vaults = new VaultFixture();
        using var session = vaults.Open(vaults.Seal("Sample"));
        var window = OpenWindow();
        try
        {
            var model = Model(window);
            model.OpenDomain([session]);
            var documents = Child(model.Roots[0], "Documents");
            var selected = Child(documents, "a.txt");
            string cipherPath = vaults.SealedPath(selected);
            byte[] cipher = File.ReadAllBytes(cipherPath);
            cipher[^1] ^= 1;
            File.WriteAllBytes(cipherPath, cipher);
            File.Delete(vaults.SealedPath(Child(documents, "b.txt")));

            var folderLabel = await RenderedLabel(window, "Documents/");
            Assert.IsType<TreeViewItem>(folderLabel.FindAncestorOfType<TreeViewItem>()).IsExpanded = true;
            var fileLabel = await RenderedLabel(window, "a.txt");
            var tree = Control<TreeView>(window, "Tree");
            var menu = tree.ContextMenu!;
            Click(window, fileLabel, MouseButton.Right);
            await WaitFor(() => menu.IsOpen, "the file context menu");
            Assert.Same(selected, Assert.Single(tree.SelectedItems!.Cast<object>()));
            MenuClick(MenuItems(window).Single(item => Equals(item.Header, "Quick integrity check")));
            menu.Close();

            var quick = await Modal<TestDialog>(window);
            await Finished(quick);
            var quickResult = Assert.Single(Rows(quick));
            Assert.Equal("Sample", quickResult.Name);
            Assert.Equal("OK", quickResult.Outcome);
            Assert.Equal("Documents/a.txt · 1 file checked", quickResult.Detail);
            await CloseResult(quick);

            MenuClick(Control<MenuItem>(window, "VaultFullCheck"));
            var full = await Modal<TestDialog>(window);
            await Finished(full);
            var fullResult = Assert.Single(Rows(full));
            Assert.Equal("Sample", fullResult.Name);
            Assert.Equal("FAILED", fullResult.Outcome);
            Assert.StartsWith("1 of 1 file failed", fullResult.Detail);
            Assert.Contains("Documents/a.txt — authentication failed", fullResult.Detail);
            Assert.DoesNotContain("Documents/b.txt", fullResult.Detail);
            Assert.True(full.CompletionStatus?.IsError);
            await CloseResult(full);

            Assert.Equal(cipher, File.ReadAllBytes(cipherPath));
            Assert.True(model.IsOpen);
            Assert.Same(selected, tree.SelectedItem);
        }
        finally { Close(window); }
    }

    [AvaloniaFact]
    public async Task MixedCheckSelectionGroupsByVaultAndChecksOverlappingPathsOnce()
    {
        using var vaults = new VaultFixture();
        using var first = vaults.Open(vaults.Seal("One/Shared"));
        using var second = vaults.Open(vaults.Seal("Two/Shared"));
        var window = OpenWindow();
        try
        {
            var model = Model(window);
            model.OpenDomain([first, second]);
            var tree = Control<TreeView>(window, "Tree");
            var check = Control<SplitButton>(window, "CheckTool");
            var firstRoot = model.Roots[0];
            var secondRoot = model.Roots[1];
            var documents = Child(secondRoot, "Documents");
            File.Delete(vaults.SealedPath(Child(secondRoot, "root.txt")));

            await Expand(firstRoot);
            await Expand(secondRoot);
            await Expand(documents);
            tree.SelectedItems!.Add(firstRoot);
            tree.SelectedItems.Add(Child(firstRoot, "root.txt"));
            tree.SelectedItems.Add(documents);
            tree.SelectedItems.Add(Child(documents, "a.txt"));

            var selected = await RunCheck();
            Assert.Collection(Rows(selected),
                row =>
                {
                    Assert.Equal("Shared", row.Name);
                    Assert.Equal("OK", row.Outcome);
                    Assert.Equal("4 files checked", row.Detail);
                },
                row =>
                {
                    Assert.Equal("Shared", row.Name);
                    Assert.Equal("OK", row.Outcome);
                    Assert.Equal("3 files checked", row.Detail);
                });
            await CloseResult(selected);

            tree.SelectedItems.Clear();
            var all = await RunCheck();
            Assert.Collection(Rows(all),
                row => Assert.Equal("4 files checked", row.Detail),
                row =>
                {
                    Assert.Equal("FAILED", row.Outcome);
                    Assert.StartsWith("1 of 4 files failed", row.Detail);
                    Assert.Contains("root.txt — file missing", row.Detail);
                });
            await CloseResult(all);

            async Task Expand(VaultNode node)
            {
                var row = await WaitFor(() => tree.GetVisualDescendants().OfType<TreeViewItem>()
                    .SingleOrDefault(item => ReferenceEquals(item.DataContext, node)), "the tree row");
                row.IsExpanded = true;
            }

            async Task<TestDialog> RunCheck()
            {
                Click(window, check);
                var dialog = await Modal<TestDialog>(window);
                await Finished(dialog);
                return dialog;
            }
        }
        finally { Close(window); }
    }

    [AvaloniaFact]
    public async Task ContextMenuTargetsTheRightClickedRowAndRunsBothIntegrityCommands()
    {
        using var vaults = new VaultFixture();
        using var first = vaults.Open(vaults.Seal("First"));
        using var second = vaults.Open(vaults.Seal("Second"));
        var window = OpenWindow();
        try
        {
            var tree = Control<TreeView>(window, "Tree");
            var menu = tree.ContextMenu!;
            menu.Open(tree);
            Assert.All(MenuItems(window), item => Assert.False(item.IsEffectivelyEnabled));
            menu.Close();

            var model = Model(window);
            model.OpenDomain([first, second]);
            var firstLabel = await RenderedLabel(window, "First/");
            var secondLabel = await RenderedLabel(window, "Second/");
            Click(window, firstLabel);
            Assert.Same(model.Roots[0], tree.SelectedItem);

            Click(window, secondLabel, MouseButton.Right);
            await WaitFor(() => menu.IsOpen, "the tree context menu");
            Assert.Same(model.Roots[1], Assert.Single(tree.SelectedItems!.Cast<object>()));
            var items = MenuItems(window);
            Assert.All(items, item => Assert.True(item.IsEffectivelyEnabled));
            MenuClick(items.Single(item => Equals(item.Header, "Quick integrity check")));
            menu.Close();
            var quick = await Modal<TestDialog>(window);
            await Finished(quick);
            var row = Assert.Single(Rows(quick));
            Assert.Equal("Second", row.Name);
            Assert.Equal("4 files checked", row.Detail);
            await CloseResult(quick);

            menu.Open(tree);
            MenuClick(items.Single(item => Equals(item.Header, "Full integrity check")));
            menu.Close();
            var full = await Modal<TestDialog>(window);
            await Finished(full);
            Assert.Equal("4 files verified", Assert.Single(Rows(full)).Detail);
            await CloseResult(full);
            Assert.True(model.IsOpen);
            Assert.Single(second.Find("root"));
        }
        finally { Close(window); }
    }
}
