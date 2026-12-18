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
using Avalonia.VisualTree;
using MangoSeal.Core;
using Xunit;
using static MangoSeal.Gui.Tests.HeadlessUi;
using static MangoSeal.Gui.Tests.ViewModelTests;

namespace MangoSeal.Gui.Tests;

public sealed class ChangePasswordTests
{
    [AvaloniaTheory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ChangesSelectedVaultsOrAllAndReopensChangedSessions(bool selectFirst)
    {
        using var vaults = new VaultFixture();
        using var first = vaults.Open(vaults.Seal("First"));
        using var second = vaults.Open(vaults.Seal("Second", empty: true));
        string newPassword = Guid.NewGuid().ToString("N");
        var window = OpenWindow();
        try
        {
            var model = Model(window);
            model.OpenDomain([first, second]);
            if (selectFirst)
            {
                var root = model.Roots[0];
                var tree = Control<TreeView>(window, "Tree");
                var item = await WaitFor(() => tree.GetVisualDescendants().OfType<TreeViewItem>()
                    .SingleOrDefault(row => ReferenceEquals(row.DataContext, root)), "the first vault root");
                item.IsExpanded = true;
                await RenderedLabel(window, "root.txt");
                tree.SelectedItems!.Add(root);
                tree.SelectedItems.Add(Child(root, "root.txt"));
            }

            var dialog = await OpenChangePassword(window);
            Click(dialog, Control<RadioButton>(dialog, "RotateOption"));
            Assert.Equal(selectFirst ? "Rotate the key for 1 vault" : "Rotate the key for 2 vaults",
                Text(dialog, "ScopeLabel"));
            string? paths = Control<SelectableTextBlock>(dialog, "VaultPaths").Text;
            Assert.Equal(selectFirst ? first.SealedRoot : $"{first.SealedRoot}\n{second.SealedRoot}", paths);

            EnterPasswords(dialog, vaults.Password, newPassword);
            Control<TextBox>(dialog, "ConfirmPasswordInput").Text = Guid.NewGuid().ToString("N");
            Click(dialog, Control<Button>(dialog, "ActionButton"));
            Assert.Equal("The new passwords do not match.", Text(dialog, "PromptError"));
            Assert.True(Control<TextBox>(dialog, "ConfirmPasswordInput").IsEffectivelyVisible);
            Assert.Empty(Rows(dialog));

            EnterPasswords(dialog, vaults.Password, newPassword);
            Click(dialog, Control<Button>(dialog, "ActionButton"));
            await Finished(dialog);
            var rows = Rows(dialog);
            Assert.Equal(selectFirst ? 1 : 2, rows.Count);
            Assert.All(rows, row => Assert.Equal("Rotated", row.Outcome));
            Assert.All(rows, row => Assert.False(Directory.Exists(row.Detail + ".rekey-original")));
            await CloseResult(dialog);

            var reopened = model.SessionsFor([]);
            Assert.Equal(2, reopened.Count);
            Assert.NotSame(first, reopened[0]);
            Assert.Throws<ObjectDisposedException>(() => first.Find("root"));
            Assert.Equal(4, reopened[0].Verify(quick: false).Ok);
            Assert.Throws<VaultOpenException>(() => vaults.Open(first.SealedRoot));
            using var firstAgain = vaults.Open(first.SealedRoot, newPassword);
            Assert.Equal(4, firstAgain.Verify(quick: false).Ok);
            if (selectFirst)
            {
                Assert.Same(second, reopened[1]);
                using var secondAgain = vaults.Open(second.SealedRoot);
                Assert.Empty(secondAgain.Root.Children);
            }
            else
            {
                Assert.NotSame(second, reopened[1]);
                Assert.Throws<ObjectDisposedException>(() => second.Find("root"));
                Assert.Throws<VaultOpenException>(() => vaults.Open(second.SealedRoot));
                using var secondAgain = vaults.Open(second.SealedRoot, newPassword);
                Assert.Empty(secondAgain.Root.Children);
            }
        }
        finally { Close(window); }
    }

    [AvaloniaFact]
    public async Task DifferentCurrentPasswordsStopTheBatchBeforeAnyVaultChanges()
    {
        using var vaults = new VaultFixture();
        string otherPassword = Guid.NewGuid().ToString("N");
        using var first = vaults.Open(vaults.Seal("First"));
        using var second = vaults.Open(vaults.Seal("Second", password: otherPassword), otherPassword);
        var paths = new[] { first.SealedRoot, second.SealedRoot };
        byte[][] originalDbs = paths.Select(path => File.ReadAllBytes(Path.Combine(path, "mango.db"))).ToArray();
        var window = OpenWindow();
        try
        {
            var model = Model(window);
            model.OpenDomain([first, second]);
            var cancelled = await OpenChangePassword(window);
            Click(cancelled, Control<Button>(cancelled, "CancelButton"));
            await WaitFor(() => !cancelled.IsVisible, "the password prompt to close");

            var dialog = await OpenChangePassword(window);
            EnterPasswords(dialog, vaults.Password, Guid.NewGuid().ToString("N"));
            Click(dialog, Control<Button>(dialog, "ActionButton"));
            await Finished(dialog);

            Assert.Equal("Validation failed. Changed 0 of 2 vaults.", Text(dialog, "ProgressLine"));
            Assert.Collection(Rows(dialog),
                row => Assert.Equal(("First", "Pending"), (row.Name, row.Outcome)),
                row => Assert.Equal(("Second", "Failed"), (row.Name, row.Outcome)));
            await CloseResult(dialog);

            Assert.Equal(new[] { first, second }, model.SessionsFor([]));
            for (int i = 0; i < paths.Length; i++)
            {
                Assert.Equal(originalDbs[i], File.ReadAllBytes(Path.Combine(paths[i], "mango.db")));
                Assert.False(Directory.Exists(paths[i] + ".rekey-working"));
                Assert.False(Directory.Exists(paths[i] + ".rekey-original"));
            }
        }
        finally { Close(window); }
    }

    [AvaloniaFact]
    public async Task ARewriteFailureStopsTheQueueAndKeepsTheCommittedVaultUsable()
    {
        using var vaults = new VaultFixture();
        using var first = vaults.Open(vaults.Seal("First"));
        using var damaged = vaults.Open(vaults.Seal("Second"));
        using var pending = vaults.Open(vaults.Seal("Third"));
        string newPassword = Guid.NewGuid().ToString("N");
        var window = OpenWindow();
        try
        {
            var model = Model(window);
            model.OpenDomain([first, damaged, pending]);

            // Leave the catalogs readable. The second vault should fail when the rewrite
            // authenticates a file, after the first vault has finished.
            string sealedFile = vaults.SealedPath(Child(model.Roots[1], "root.txt"));
            byte[] bytes = File.ReadAllBytes(sealedFile);
            bytes[^1] ^= 1;
            File.WriteAllBytes(sealedFile, bytes);

            var dialog = await OpenChangePassword(window);
            Click(dialog, Control<RadioButton>(dialog, "RotateOption"));
            EnterPasswords(dialog, vaults.Password, newPassword);
            Click(dialog, Control<Button>(dialog, "ActionButton"));
            await Finished(dialog);

            Assert.Equal("Key rotation stopped. Rotated keys for 1 of 3 vaults.", Text(dialog, "ProgressLine"));
            Assert.Collection(Rows(dialog),
                row => Assert.Equal(("First", "Rotated"), (row.Name, row.Outcome)),
                row => Assert.Equal(("Second", "Failed"), (row.Name, row.Outcome)),
                row => Assert.Equal(("Third", "Pending"), (row.Name, row.Outcome)));
            await CloseResult(dialog);

            var sessions = model.SessionsFor([]);
            Assert.NotSame(first, sessions[0]);
            Assert.Same(damaged, sessions[1]);
            Assert.Same(pending, sessions[2]);
            Assert.Equal(bytes, File.ReadAllBytes(sealedFile));
            using var firstAgain = vaults.Open(first.SealedRoot, newPassword);
            using var secondAgain = vaults.Open(damaged.SealedRoot);
            using var thirdAgain = vaults.Open(pending.SealedRoot);
            Assert.Equal(4, firstAgain.Verify(quick: false).Ok);
            Assert.Equal(1, secondAgain.Verify(quick: false).Failed);
            Assert.Equal(4, thirdAgain.Verify(quick: false).Ok);
        }
        finally { Close(window); }
    }

    [AvaloniaFact]
    public async Task FastChangePreservesTheOpenSessionAndEncryptedPaths()
    {
        using var vaults = new VaultFixture();
        using var original = vaults.Open(vaults.Seal("Wrapped"));
        byte[] db = File.ReadAllBytes(Path.Combine(original.SealedRoot, "mango.db"));
        var window = OpenWindow();
        try
        {
            var model = Model(window);
            model.OpenDomain([original]);
            var file = Child(model.Roots[0], "root.txt");
            string sealedPath = vaults.SealedPath(file);
            byte[] fileBytes = File.ReadAllBytes(sealedPath);
            var dialog = await OpenChangePassword(window);
            Assert.True(Control<RadioButton>(dialog, "FastOption").IsChecked);
            Assert.Equal("Change the password for 1 vault", Text(dialog, "ScopeLabel"));
            string password = Guid.NewGuid().ToString("N");
            EnterPasswords(dialog, vaults.Password, password);
            Click(dialog, Control<Button>(dialog, "ActionButton"));
            await Finished(dialog);
            Assert.Equal("Changed", Assert.Single(Rows(dialog)).Outcome);
            await CloseResult(dialog);

            Assert.Same(original, Assert.Single(model.SessionsFor([])));
            Assert.Equal(fileBytes, File.ReadAllBytes(sealedPath));
            Assert.False(db.SequenceEqual(File.ReadAllBytes(Path.Combine(original.SealedRoot, "mango.db"))));
            Assert.Throws<VaultOpenException>(() => vaults.Open(original.SealedRoot));
            using var reopened = vaults.Open(original.SealedRoot, password);
            Assert.Equal(4, reopened.Verify(quick: false).Ok);
        }
        finally { Close(window); }
    }

    [AvaloniaFact]
    public async Task LegacyRotationExplainsTheUpgradeAndCanKeepThePassword()
    {
        using var vaults = new VaultFixture();
        using var original = vaults.Open(vaults.Seal("Legacy", legacy: true));
        var window = OpenWindow();
        try
        {
            var model = Model(window);
            model.OpenDomain([original]);
            Assert.False(original.UsesWrappedKey);
            var dialog = await OpenChangePassword(window);
            Assert.False(Control<RadioButton>(dialog, "FastOption").IsEnabled);
            Assert.True(Control<RadioButton>(dialog, "RotateOption").IsChecked);
            Assert.True(Control<TextBlock>(dialog, "UpgradeNotice").IsVisible);
            Control<TextBox>(dialog, "CurrentPasswordInput").Text = vaults.Password;
            Click(dialog, Control<Button>(dialog, "ActionButton"));
            await Finished(dialog);
            Assert.Equal("Rotated", Assert.Single(Rows(dialog)).Outcome);
            await CloseResult(dialog);

            var rotated = Assert.Single(model.SessionsFor([]));
            Assert.True(rotated.UsesWrappedKey);
            Assert.NotSame(original, rotated);
            using var reopened = vaults.Open(original.SealedRoot);
            Assert.True(reopened.UsesWrappedKey);
            Assert.Equal(4, reopened.Verify(quick: false).Ok);

            var next = await OpenChangePassword(window);
            Assert.True(Control<RadioButton>(next, "FastOption").IsEnabled);
            Assert.True(Control<RadioButton>(next, "FastOption").IsChecked);
            Click(next, Control<Button>(next, "CancelButton"));
            await WaitFor(() => !next.IsVisible, "the password prompt to close");
        }
        finally { Close(window); }
    }

    private static Task<ChangePasswordDialog> OpenChangePassword(MainWindow owner)
    {
        MenuClick(Control<MenuItem>(owner, "VaultChangePassword"));
        return Modal<ChangePasswordDialog>(owner);
    }

    private static void EnterPasswords(ChangePasswordDialog dialog, string current, string replacement)
    {
        Control<TextBox>(dialog, "CurrentPasswordInput").Text = current;
        Control<TextBox>(dialog, "NewPasswordInput").Text = replacement;
        Control<TextBox>(dialog, "ConfirmPasswordInput").Text = replacement;
    }
}

