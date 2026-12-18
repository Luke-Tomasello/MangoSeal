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
using Avalonia.Interactivity;
using Xunit;
using static MangoSeal.Gui.Tests.HeadlessUi;
using static MangoSeal.Gui.Tests.ViewModelTests;

namespace MangoSeal.Gui.Tests;

public sealed class DialogTests
{
    [AvaloniaFact]
    public async Task FullCheckReportsASelectedDamagedBranchAndKeepsTheDomainOpen()
    {
        using var vaults = new VaultFixture();
        using var healthy = vaults.Open(vaults.Seal("Healthy"));
        using var damaged = vaults.Open(vaults.SealWithDamagedBranch("Damaged"));
        var window = OpenWindow();
        try
        {
            var model = Model(window);
            model.OpenDomain([healthy, damaged]);
            var branch = Child(Child(model.Roots[1], "Documents"), "Sub");
            var dialog = new TestDialog([healthy, damaged], quick: false, selected: [model.Roots[0], branch]);
            var progress = Control<TextBlock>(dialog, "ProgressLine");
            var updates = new List<string?>();
            progress.PropertyChanged += (_, change) =>
            {
                if (change.Property == TextBlock.TextProperty)
                    updates.Add(progress.Text);
            };

            var completion = dialog.ShowDialog(window);
            await Finished(dialog);
            Assert.Contains(updates, line => line?.StartsWith("Verifying “Healthy”") == true);
            Assert.Contains(updates, line => line?.StartsWith("Verifying “Damaged”") == true);
            Assert.Equal("1 of 2 vaults had problems.", progress.Text);
            Assert.True(dialog.CompletionStatus?.IsError);
            Assert.StartsWith("Integrity problems in 1 vault · ", dialog.CompletionStatus?.Text);
            Assert.Collection(Rows(dialog),
                row =>
                {
                    Assert.Equal("Healthy", row.Name);
                    Assert.Equal("OK", row.Outcome);
                    Assert.Equal("4 files verified", row.Detail);
                },
                row =>
                {
                    Assert.Equal("Damaged", row.Name);
                    Assert.Equal("FAILED", row.Outcome);
                    Assert.StartsWith("1 damaged branch", row.Detail);
                    Assert.Contains("Documents/Sub/ — subfolder catalog missing", row.Detail);
                });

            await CloseResult(dialog);
            await completion;
            Assert.True(model.IsOpen);
            Assert.Equal(2, model.Roots.Count);
            Assert.Single(healthy.Find("root"));
            Assert.Single(damaged.Find("root"));
        }
        finally { Close(window); }
    }

    [AvaloniaFact]
    public async Task CancelIntegrityCheckShowsACancelledRowAndChangesCancelToClose()
    {
        using var vaults = new VaultFixture();
        using var session = vaults.Open(vaults.Seal("Sample"));
        var window = OpenWindow();
        var dialog = new TestDialog([session], quick: true);
        try
        {
            var model = Model(window);
            model.OpenDomain([session]);
            CancelAtStart(dialog, "Checking");

            var completion = dialog.ShowDialog(window);
            await Finished(dialog);
            Assert.Equal("Cancelled — 0 of 1 vault tested.", Text(dialog, "ProgressLine"));
            var row = Assert.Single(Rows(dialog));
            Assert.Equal("Cancelled", row.Outcome);
            Assert.Equal("Verification stopped before completion.", row.Detail);

            await CloseResult(dialog);
            await completion;
            Assert.True(model.IsOpen);
            Assert.Single(session.Find("root"));
        }
        finally { Close(window); }
    }

    [AvaloniaFact]
    public async Task CancelExtractionFromItsActionButtonLeavesTheDestinationUncreated()
    {
        using var vaults = new VaultFixture();
        using var session = vaults.Open(vaults.Seal("Sample"));
        string destination = vaults.InFixture("Destination");
        var window = OpenWindow();
        var dialog = new ExtractDialog([new ExtractJob(session, [], destination)]);
        try
        {
            var model = Model(window);
            model.OpenDomain([session]);
            CancelAtStart(dialog, "Exporting");

            var completion = dialog.ShowDialog(window);
            await Finished(dialog);
            Assert.Equal("Cancelled — 0 of 1 vault finished.", Text(dialog, "ProgressLine"));
            Assert.Equal("Cancelled", Assert.Single(Rows(dialog)).Outcome);
            Assert.False(Directory.Exists(destination));

            await CloseResult(dialog);
            await completion;
            Assert.True(model.IsOpen);
            Assert.Single(session.Find("root"));
        }
        finally { Close(window); }
    }

    private static void CancelAtStart(Window dialog, string expectedProgress)
    {
        // Raise the real XAML button event on the first progress update, before the worker starts.
        // This avoids racing a tiny fixture that may finish before a pointer click can arrive.
        var progress = Control<TextBlock>(dialog, "ProgressLine");
        var action = Control<Button>(dialog, "ActionButton");
        progress.PropertyChanged += (_, change) =>
        {
            if (change.Property == TextBlock.TextProperty &&
                progress.Text?.StartsWith(expectedProgress, StringComparison.Ordinal) == true &&
                action.IsEnabled && Equals(action.Content, "Cancel"))
            {
                action.RaiseEvent(new RoutedEventArgs(Avalonia.Controls.Button.ClickEvent));
            }
        };
    }
}
