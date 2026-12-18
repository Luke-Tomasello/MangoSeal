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

using Avalonia.Controls;
using Avalonia.Headless.XUnit;
using MangoSeal.Core;
using Xunit;
using static MangoSeal.Gui.Tests.HeadlessUi;
using static MangoSeal.Gui.Tests.ViewModelTests;

namespace MangoSeal.Gui.Tests;

public sealed class VaultConversionTests
{
    [AvaloniaFact]
    public async Task SealOffersSubfoldersWhenThePickerReturnsOnlyOneParent()
    {
        using var fixture = new VaultFixture();
        using var previous = fixture.Open(fixture.Seal("Previous", empty: true));
        var window = OpenWindow();
        try
        {
            var model = Model(window);
            model.OpenDomain([previous]);
            string parent = fixture.InFixture("Projects");
            string first = CreateFolder(fixture, "Projects/First");
            string second = CreateFolder(fixture, "Projects/Second");
            string skip = CreateFolder(fixture, "Projects/Skip");
            string sealedChild = fixture.Seal("Projects/Already Sealed", empty: true);
            var picker = new PickerStub();
            picker.Choose(parent);

            MenuClick(Control<MenuItem>(window, "FileSeal"));
            var dialog = await Modal<VaultConversionDialog>(window);
            Assert.True(Assert.Single(picker.Requests).AllowMultiple);
            Assert.Equal("Select folders to seal", Text(dialog, "ScopeLabel"));
            Assert.False(Control<Button>(dialog, "ActionButton").IsEnabled);
            var choices = Choices(dialog);
            Assert.Equal(new[] { "This whole folder", "First", "Second", "Skip" },
                choices.Select(choice => Assert.IsType<TextBlock>(choice.Content).Text));

            Click(dialog, Control<Button>(dialog, "SelectAllButton"));
            Assert.False(choices[0].IsChecked);
            Assert.All(choices.Skip(1), choice => Assert.True(choice.IsChecked));
            Click(dialog, choices[0]);
            Assert.True(choices[0].IsChecked);
            Assert.All(choices.Skip(1), choice => Assert.False(choice.IsChecked));

            Click(dialog, choices[1]);
            Click(dialog, choices[2]);
            Assert.False(choices[0].IsChecked);
            Assert.Equal("Seal 2 folders in place", Text(dialog, "ScopeLabel"));
            Assert.Same(previous, Assert.Single(model.SessionsFor([])));

            EnterPassword(dialog, fixture.Password);
            Control<TextBox>(dialog, "ConfirmPasswordInput").Text = Guid.NewGuid().ToString("N");
            Click(dialog, Control<Button>(dialog, "ActionButton"));
            Assert.Equal("The passwords do not match.", Text(dialog, "PromptError"));
            Assert.False(File.Exists(Path.Combine(first, "mango.db")));
            EnterPassword(dialog, fixture.Password);

            Click(dialog, Control<Button>(dialog, "ActionButton"));
            // This seals and reopens two vaults with the default Argon2id cost.
            await Finished(dialog, timeout: TimeSpan.FromMinutes(1));
            Assert.Equal(new[] { "Sealed", "Sealed" }, Rows(dialog).Select(row => row.Outcome));
            Assert.Same(previous, Assert.Single(model.SessionsFor([])));
            await CloseResult(dialog);
            await WaitFor(() => model.Roots.Count == 2, "the sealed vaults to open");

            var opened = model.SessionsFor([]);
            Assert.Equal(new[] { first, second }, opened.Select(vault => vault.SealedRoot));
            Assert.All(opened, vault =>
            {
                Assert.True(vault.UsesWrappedKey);
                Assert.Equal(1, vault.Verify(quick: false).Ok);
                Assert.True(File.Exists(Path.Combine(vault.SealedRoot, "mango.db")));
                Assert.False(File.Exists(Path.Combine(vault.SealedRoot, "report.txt")));
            });
            Assert.Throws<ObjectDisposedException>(() => previous.Find("report"));
            Assert.False(File.Exists(Path.Combine(parent, "mango.db")));
            Assert.Equal("disposable report", File.ReadAllText(Path.Combine(skip, "report.txt")));
            using var stillSealed = fixture.Open(sealedChild);
            Assert.Empty(stillSealed.Root.Children);
        }
        finally { Close(window); }
    }

    [AvaloniaFact]
    public async Task SealPreflightValidatesEveryFolderBeforeWriting()
    {
        using var fixture = new VaultFixture();
        using var previous = fixture.Open(fixture.Seal("Previous", empty: true));
        var window = OpenWindow();
        try
        {
            var model = Model(window);
            model.OpenDomain([previous]);
            string first = CreateFolder(fixture, "First");
            string second = CreateFolder(fixture, "Second");
            string occupied = CreateFolder(fixture, "Second.seal-working");
            var picker = new PickerStub();
            picker.Choose(first, second);
            MenuClick(Control<MenuItem>(window, "FileSeal"));
            var dialog = await Modal<VaultConversionDialog>(window);

            EnterPassword(dialog, fixture.Password);
            Click(dialog, Control<Button>(dialog, "ActionButton"));
            await Finished(dialog);
            Assert.Equal("Preflight failed. Sealed 0 of 2 folders.", Text(dialog, "ProgressLine"));
            Assert.Collection(Rows(dialog),
                row => Assert.Equal("Pending", row.Outcome),
                row =>
                {
                    Assert.Equal("Failed", row.Outcome);
                    Assert.Contains(occupied, row.Detail);
                });
            await CloseResult(dialog);
            Assert.Same(previous, Assert.Single(model.SessionsFor([])));
            Assert.All(new[] { first, second, occupied }, folder =>
            {
                Assert.Equal("disposable report", File.ReadAllText(Path.Combine(folder, "report.txt")));
                Assert.False(File.Exists(Path.Combine(folder, "mango.db")));
            });
        }
        finally { Close(window); }
    }

    [AvaloniaFact]
    public async Task UnsealRequiresExplicitScopeAndRemovesOnlyCompletedVaults()
    {
        using var fixture = new VaultFixture();
        using var first = fixture.Open(fixture.Seal("First"));
        using var second = fixture.Open(fixture.Seal("Second"));
        var window = OpenWindow();
        try
        {
            var model = Model(window);
            model.OpenDomain([first, second]);
            var dialog = await OpenUnseal(window);
            var targets = Choices(dialog);
            Assert.Equal(2, targets.Length);
            Assert.All(targets, target => Assert.False(target.IsChecked));
            Assert.False(Control<Button>(dialog, "ActionButton").IsEnabled);

            Click(dialog, Control<Button>(dialog, "SelectAllButton"));
            Assert.All(targets, target => Assert.True(target.IsChecked));
            Click(dialog, targets[1]);
            Click(dialog, Control<Button>(dialog, "ActionButton"));
            await Finished(dialog);
            Assert.Equal("Unsealed", Assert.Single(Rows(dialog)).Outcome);
            Assert.Equal("original file A", File.ReadAllText(Path.Combine(first.SealedRoot, "Documents", "a.txt")));
            Assert.False(File.Exists(Path.Combine(first.SealedRoot, "mango.db")));
            Assert.True(File.Exists(Path.Combine(second.SealedRoot, "mango.db")));
            Assert.Same(second, Assert.Single(model.SessionsFor([])));
            await CloseResult(dialog);

            var last = await OpenUnseal(window);
            Assert.True(Assert.Single(Choices(last)).IsChecked);
            Click(last, Control<Button>(last, "ActionButton"));
            await Finished(last);
            Assert.Equal("Unsealed", Assert.Single(Rows(last)).Outcome);
            await CloseResult(last);
            Assert.False(model.IsOpen);
            Assert.Empty(model.Roots);
        }
        finally { Close(window); }
    }

    [AvaloniaFact]
    public async Task UnsealPreflightChecksForUncatalogedFilesAcrossTheBatch()
    {
        using var fixture = new VaultFixture();
        using var first = fixture.Open(fixture.Seal("First"));
        using var second = fixture.Open(fixture.Seal("Second"));
        var window = OpenWindow();
        try
        {
            var model = Model(window);
            model.OpenDomain([first, second]);
            var tree = Control<TreeView>(window, "Tree");
            await RenderedLabel(window, "Second/");
            tree.SelectedItems!.Add(model.Roots[1]);
            var dialog = await OpenUnseal(window);
            var targets = Choices(dialog);
            Assert.False(targets[0].IsChecked);
            Assert.True(targets[1].IsChecked);

            string extra = Path.Combine(second.SealedRoot, "untracked.txt");
            File.WriteAllText(extra, "keep this content");
            Click(dialog, Control<Button>(dialog, "SelectAllButton"));
            Click(dialog, Control<Button>(dialog, "ActionButton"));
            await Finished(dialog);

            Assert.Equal("Preflight failed. Unsealed 0 of 2 vaults.", Text(dialog, "ProgressLine"));
            Assert.Collection(Rows(dialog),
                row => Assert.Equal("Pending", row.Outcome),
                row =>
                {
                    Assert.Equal("Failed", row.Outcome);
                    Assert.Contains("untracked.txt", row.Detail);
                });
            await CloseResult(dialog);
            Assert.Equal(new[] { first, second }, model.SessionsFor([]));
            Assert.Equal("keep this content", File.ReadAllText(extra));
            foreach (var vault in model.SessionsFor([]))
            {
                Assert.True(File.Exists(Path.Combine(vault.SealedRoot, "mango.db")));
                Assert.False(Directory.Exists(vault.SealedRoot + ".unseal-working"));
            }
        }
        finally { Close(window); }
    }

    [AvaloniaFact]
    public async Task AFailedUnsealReportsThePlaintextWorkingPathAndStopsTheBatch()
    {
        using var fixture = new VaultFixture();
        using var first = fixture.Open(fixture.Seal("First"));
        using var second = fixture.Open(fixture.Seal("Second"));
        using var third = fixture.Open(fixture.Seal("Third"));
        var window = OpenWindow();
        try
        {
            var model = Model(window);
            model.OpenDomain([first, second, third]);
            string encrypted = fixture.SealedPath(Child(model.Roots[1], "root.txt"));
            byte[] damaged = File.ReadAllBytes(encrypted);
            damaged[^1] ^= 1;
            File.WriteAllBytes(encrypted, damaged);

            var dialog = await OpenUnseal(window);
            Click(dialog, Control<Button>(dialog, "SelectAllButton"));
            Click(dialog, Control<Button>(dialog, "ActionButton"));
            await Finished(dialog);

            Assert.Collection(Rows(dialog),
                row => Assert.Equal("Unsealed", row.Outcome),
                row =>
                {
                    Assert.Equal("Failed", row.Outcome);
                    Assert.Contains("Incomplete plaintext working tree", row.Detail);
                    Assert.Contains(second.SealedRoot + ".unseal-working", row.Detail);
                },
                row => Assert.Equal("Pending", row.Outcome));
            Assert.Equal(new[] { second, third }, model.SessionsFor([]));
            Assert.Equal(damaged, File.ReadAllBytes(encrypted));
            Assert.True(File.Exists(Path.Combine(third.SealedRoot, "mango.db")));
            Assert.False(Directory.Exists(third.SealedRoot + ".unseal-working"));
            await CloseResult(dialog);
        }
        finally { Close(window); }
    }

    private static string CreateFolder(VaultFixture fixture, string name)
    {
        string folder = fixture.InFixture(name);
        Directory.CreateDirectory(folder);
        File.WriteAllText(Path.Combine(folder, "report.txt"), "disposable report");
        return folder;
    }

    private static void EnterPassword(VaultConversionDialog dialog, string value)
    {
        Control<TextBox>(dialog, "PasswordInput").Text = value;
        Control<TextBox>(dialog, "ConfirmPasswordInput").Text = value;
    }

    private static Task<VaultConversionDialog> OpenUnseal(MainWindow window)
    {
        MenuClick(Control<MenuItem>(window, "VaultUnseal"));
        return Modal<VaultConversionDialog>(window);
    }

    private static CheckBox[] Choices(VaultConversionDialog dialog) =>
        Control<StackPanel>(dialog, "TargetList").Children.OfType<CheckBox>().ToArray();
}
