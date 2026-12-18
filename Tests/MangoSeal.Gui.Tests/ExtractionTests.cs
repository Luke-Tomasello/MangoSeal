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

public sealed class ExtractionTests
{
    [AvaloniaTheory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task WindowBuildsSeparateExtractJobsForVaultsWithTheSameName(bool selectItems)
    {
        using var vaults = new VaultFixture();
        using var first = vaults.Open(vaults.Seal("One/Shared"));
        using var second = vaults.Open(vaults.Seal("Two/Shared"));
        string dest = vaults.InFixture("Destination");
        Directory.CreateDirectory(dest);
        var window = OpenWindow();
        try
        {
            var model = Model(window);
            model.OpenDomain([first, second]);
            await WaitFor(() => MenuItems(window).Count == 3, "the export menu");
            var tree = Control<TreeView>(window, "Tree");
            var left = model.Roots[0];
            var right = model.Roots[1];
            if (selectItems)
            {
                foreach (var root in model.Roots)
                {
                    var row = await WaitFor(() => tree.GetRealizedContainers().OfType<TreeViewItem>()
                        .SingleOrDefault(item => ReferenceEquals(item.DataContext, root)), "a vault root");
                    row.IsExpanded = true;
                }
                await WaitFor(() => tree.GetVisualDescendants().OfType<TreeViewItem>().Count() >= 6, "both expanded vaults");
                tree.SelectedItems!.Add(Child(left, "root.txt"));
                tree.SelectedItems.Add(right);
                tree.SelectedItems.Add(Child(right, "root.txt"));
            }
            else
            {
                Assert.Empty(tree.SelectedItems!);
            }

            var picker = new PickerStub();
            picker.Choose(dest);
            if (selectItems)
                MenuClick(Control<MenuItem>(window, "VaultExport"));
            else
                Click(window, Control<Button>(window, "ExportTool"));
            var dialog = await Modal<ExtractDialog>(window);
            await Finished(dialog);
            Assert.False(Assert.Single(picker.Requests).AllowMultiple);
            Assert.Equal("Export complete for 2 vaults.", Text(dialog, "ProgressLine"));
            Assert.Collection(Rows(dialog),
                row =>
                {
                    Assert.Equal("Shared → Shared", row.Name);
                    Assert.Equal("OK", row.Outcome);
                    Assert.Equal(selectItems ? "1 exported" : "4 exported", row.Detail);
                },
                row =>
                {
                    Assert.Equal("Shared → Shared (2)", row.Name);
                    Assert.Equal("OK", row.Outcome);
                    Assert.Equal("4 exported", row.Detail);
                });

            string firstDest = Path.Combine(dest, "Shared");
            Assert.Equal(new string('r', 1600), File.ReadAllText(Path.Combine(firstDest, "root.txt")));
            if (selectItems)
                Assert.False(Directory.Exists(Path.Combine(firstDest, "Documents")));
            else
                AssertWholeTree(firstDest);
            AssertWholeTree(Path.Combine(dest, "Shared (2)"));

            Assert.False(model.HasTemporaryStatus);
            await CloseResult(dialog);
            await WaitFor(() => model.HasTemporaryStatus, "the export completion message");
            Assert.StartsWith("Export complete for 2 vaults · ", Text(window, "StatusLeft"));
            Assert.True(model.LeftStatus.IsSuccess);
            Assert.True(model.IsOpen);
            Assert.Equal(2, model.Roots.Count);
            Assert.Single(first.Find("root"));
            Assert.Single(second.Find("root"));
        }
        finally { Close(window); }
    }

    [AvaloniaTheory]
    [InlineData("Overwrite All", true, false, 1, "2 exported")]
    [InlineData("Skip All", false, false, 1, "0 exported, 2 skipped")]
    [InlineData("Overwrite", true, false, 2, "2 exported")]
    [InlineData("Skip", false, false, 2, "0 exported, 2 skipped")]
    [InlineData("Cancel", false, true, 1, "0 exported")]
    [InlineData(null, false, true, 1, "0 exported")]
    public async Task CollisionsApplyPerFileOrToTheRestOfTheJob(string? choice, bool overwrite,
        bool cancel, int expectedPrompts, string detail)
    {
        using var vaults = new VaultFixture();
        using var session = vaults.Open(vaults.Seal("Sample"));
        string destination = vaults.InFixture("Result");
        string first = Path.Combine(destination, "Documents", "a.txt");
        string second = Path.Combine(destination, "Documents", "b.txt");
        Directory.CreateDirectory(Path.GetDirectoryName(first)!);
        File.WriteAllText(first, "existing A");
        File.WriteAllText(second, "existing B");

        var window = OpenWindow();
        var dialog = new ExtractDialog([new ExtractJob(session, ["Documents/a.txt", "Documents/b.txt"], destination)]);
        try
        {
            var model = Model(window);
            model.OpenDomain([session]);
            var completion = dialog.ShowDialog(window);
            var encountered = new HashSet<string>(StringComparer.Ordinal);
            for (int attempt = 0; attempt < expectedPrompts; attempt++)
            {
                var prompt = await Modal<ConflictDialog>(dialog);
                string path = Assert.IsType<string>(Text(prompt, "PathText"));
                Assert.Contains(path, new[] { "Documents/a.txt", "Documents/b.txt" });
                Assert.True(encountered.Add(path), $"Duplicate conflict prompt for {path}.");
                if (choice == null)
                    prompt.Close(); // same result as closing the dialog with its window close button
                else
                    Click(prompt, Button(prompt, choice));
                await WaitFor(() => !prompt.IsVisible, "closing the overwrite prompt");
            }

            // Fail immediately if either All variant stops for a second prompt.
            var action = Control<Button>(dialog, "ActionButton");
            await WaitFor(() => Equals(action.Content, "Close") ||
                dialog.OwnedWindows.OfType<ConflictDialog>().Any(w => w.IsVisible), "the next export state");
            Assert.DoesNotContain(dialog.OwnedWindows, w => w is ConflictDialog && w.IsVisible);
            var result = Assert.Single(Rows(dialog));
            Assert.Equal(cancel ? "Cancelled" : "OK", result.Outcome);
            Assert.Equal(detail, result.Detail);
            Assert.Equal(cancel || !overwrite, dialog.CompletionStatus?.IsWarning);
            Assert.Equal(overwrite, dialog.CompletionStatus?.IsSuccess);
            Assert.Equal(cancel ? "Cancelled — 0 of 1 vault finished." : "Export complete.", Text(dialog, "ProgressLine"));
            Assert.Equal(overwrite ? "original file A" : "existing A", File.ReadAllText(first));
            Assert.Equal(overwrite ? new string('b', 2250) : "existing B", File.ReadAllText(second));
            Assert.Empty(Directory.GetFiles(destination, "*.mstmp", SearchOption.AllDirectories));

            await CloseResult(dialog);
            await completion;
            Assert.True(model.IsOpen);
            Assert.Single(session.Find("root"));
        }
        finally { Close(window); }
    }

    private static void AssertWholeTree(string destination)
    {
        Assert.Equal("original file A", File.ReadAllText(Path.Combine(destination, "Documents", "a.txt")));
        Assert.Equal(new string('b', 2250), File.ReadAllText(Path.Combine(destination, "Documents", "b.txt")));
        Assert.Equal(new string('n', 4096), File.ReadAllText(Path.Combine(destination, "Documents", "Sub", "f.txt")));
        Assert.True(Directory.Exists(Path.Combine(destination, "Documents", "Empty")));
        Assert.Equal(4, Directory.GetFiles(destination, "*", SearchOption.AllDirectories).Length);
    }
}
