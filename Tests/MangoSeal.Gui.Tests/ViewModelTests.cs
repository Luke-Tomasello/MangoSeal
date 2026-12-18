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

using System.Reflection;
using MangoSeal.Core;
using MangoSeal.Gui.ViewModels;
using Xunit;

namespace MangoSeal.Gui.Tests;

// These tests need the public view model and Core, with no Avalonia dispatcher or window.
public sealed class ViewModelTests
{
    [Fact]
    public void SingleVaultOpensExpandedWithItsPath()
    {
        using var vaults = new VaultFixture();
        using var session = vaults.Open(vaults.Seal("One"));
        using var model = new MainViewModel();
        model.OpenDomain([session]);

        var root = Assert.Single(model.Roots);
        Assert.True(root.IsExpanded);
        Assert.Equal(session.SealedRoot, root.PathHint);
        Assert.Equal(session.SealedRoot, model.ActivePath);
        Assert.True(model.ShowActivePath);
        Assert.Equal("One — MangoSeal", model.WindowTitle);
        Assert.True(model.IsOpen);
        Assert.True(model.CanLock);
    }

    [Fact]
    public void MultipleVaultsOpenCollapsedAndClearTheSingleVaultPath()
    {
        using var vaults = new VaultFixture();
        using var first = vaults.Open(vaults.Seal("One"));
        using var second = vaults.Open(vaults.Seal("Two"));
        using var model = new MainViewModel();
        model.OpenDomain([first, second]);

        Assert.Equal(2, model.Roots.Count);
        Assert.All(model.Roots, root => Assert.False(root.IsExpanded));
        Assert.Null(model.ActivePath);
        Assert.False(model.ShowActivePath);
        Assert.Equal("2 vaults — MangoSeal", model.WindowTitle);
        Assert.True(model.CanLock);
        Assert.Equal("2 vaults", model.DetailText);
        Assert.Empty(model.SelectionText);
        Assert.Empty(model.DetailTooltip);
    }

    [Fact]
    public void ReplacementAndDisposeCloseTheSessionsTheyOwn()
    {
        using var vaults = new VaultFixture();
        using var first = vaults.Open(vaults.Seal("One"));
        using var second = vaults.Open(vaults.Seal("Two"));
        using var model = new MainViewModel();
        model.OpenDomain([first]);
        model.OpenDomain([second]);

        Assert.Throws<ObjectDisposedException>(() => first.Find("root"));
        Assert.Same(second, Assert.Single(model.SessionsFor([])));
        Assert.Equal("Two — MangoSeal", model.WindowTitle);
        Assert.Single(second.Find("root"));

        model.Dispose();
        Assert.Throws<ObjectDisposedException>(() => second.Find("root"));
        Assert.Empty(model.SessionsFor([]));
    }

    [Fact]
    public void LockClearsTheDomainAndStatusAndDisposesEverySession()
    {
        using var vaults = new VaultFixture();
        using var first = vaults.Open(vaults.Seal("One"));
        using var second = vaults.Open(vaults.Seal("Two"));
        using var model = new MainViewModel();
        model.OpenDomain([first, second]);
        model.UpdateStatus([model.Roots[0]]);
        Assert.NotEmpty(model.DetailTooltip);

        model.Lock();

        Assert.Empty(model.Roots);
        Assert.False(model.IsOpen);
        Assert.False(model.CanLock);
        Assert.Null(model.ActivePath);
        Assert.Empty(model.SelectionText);
        Assert.Empty(model.DetailText);
        Assert.Empty(model.DetailTooltip);
        Assert.Equal("Locked. The keys have been cleared.", model.Status);
        Assert.Throws<ObjectDisposedException>(() => first.Find("root"));
        Assert.Throws<ObjectDisposedException>(() => second.Find("root"));
    }

    [Fact]
    public void BrowseNodesKeepOriginalPathsSeparateFromSealedPaths()
    {
        using var vaults = new VaultFixture();
        using var session = vaults.Open(vaults.Seal("Sample"));
        using var model = new MainViewModel();
        model.OpenDomain([session]);

        var root = Assert.Single(model.Roots);
        var documents = Child(root, "Documents");
        var sub = Child(documents, "Sub");
        var file = Child(sub, "f.txt");
        Assert.Empty(root.OrigRelPath);
        Assert.Empty(root.RelTokenPath);
        Assert.Equal("Documents", documents.OrigRelPath);
        Assert.Equal("Documents/", documents.Label);
        Assert.Equal("Documents/Sub/f.txt", file.OrigRelPath);
        Assert.Equal("f.txt", file.Label);
        Assert.Equal(3, file.RelTokenPath.Split('/').Length);
        Assert.True(File.Exists(vaults.SealedPath(file)));
    }

    [Fact]
    public void NoSelectionInOneVaultShowsOnlyItsImmediateChildren()
    {
        using var vaults = new VaultFixture();
        using var session = vaults.Open(vaults.Seal("Sample"));
        using var model = new MainViewModel();
        model.OpenDomain([session]);
        long bytes = new FileInfo(vaults.SealedPath(Child(Assert.Single(model.Roots), "root.txt"))).Length;

        Assert.Empty(model.SelectionText);
        Assert.StartsWith("Sample · 1 folder, 1 file · ", model.DetailText);
        Assert.EndsWith(" sealed", model.DetailText);
        Assert.Equal($"{bytes:n0} bytes", model.DetailTooltip);
    }

    [Fact]
    public void SelectingAFolderCountsAndSizesImmediateChildrenOnly()
    {
        using var vaults = new VaultFixture();
        using var session = vaults.Open(vaults.Seal("Sample"));
        using var model = new MainViewModel();
        model.OpenDomain([session]);
        var folder = Child(Assert.Single(model.Roots), "Documents");
        long directBytes = new FileInfo(vaults.SealedPath(Child(folder, "a.txt"))).Length
            + new FileInfo(vaults.SealedPath(Child(folder, "b.txt"))).Length;
        var nested = Child(Child(folder, "Sub"), "f.txt");
        Assert.True(new FileInfo(vaults.SealedPath(nested)).Length > directBytes);

        model.UpdateStatus([folder]);

        Assert.Equal("1 folder selected", model.SelectionText);
        Assert.Equal("Documents · 2 folders, 2 files · 2.3 KB sealed", model.DetailText);
        Assert.Equal($"{directBytes:n0} bytes", model.DetailTooltip);
        Assert.True(directBytes > 2250 + "original file A".Length);
    }

    [Fact]
    public void FileAndMultiSelectionUseDifferentStatusScopes()
    {
        using var vaults = new VaultFixture();
        using var session = vaults.Open(vaults.Seal("Sample"));
        using var model = new MainViewModel();
        model.OpenDomain([session]);
        var folder = Child(Assert.Single(model.Roots), "Documents");
        var file = Child(folder, "b.txt");

        model.UpdateStatus([file]);
        Assert.Equal("1 file selected", model.SelectionText);
        Assert.Equal("b.txt · 2.2 KB sealed", model.DetailText);
        Assert.Equal($"{new FileInfo(vaults.SealedPath(file)).Length:n0} bytes", model.DetailTooltip);

        model.UpdateStatus([folder, file, Child(folder, "a.txt")]);
        Assert.Equal("1 folder and 2 files selected", model.SelectionText);
        Assert.Empty(model.DetailText);
        Assert.Empty(model.DetailTooltip);
    }

    [Fact]
    public void EmptyVaultShowsZeroCounts()
    {
        using var vaults = new VaultFixture();
        using var session = vaults.Open(vaults.Seal("Empty", empty: true));
        using var model = new MainViewModel();
        model.OpenDomain([session]);

        Assert.Equal("Empty · 0 folders, 0 files · 0 bytes sealed", model.DetailText);
        Assert.Equal("0 bytes", model.DetailTooltip);
    }

    [Fact]
    public void DamagedBranchHasSeparateLabelAndStatus()
    {
        using var vaults = new VaultFixture();
        using var session = vaults.Open(vaults.SealWithDamagedBranch("Damaged"));
        using var model = new MainViewModel();
        model.OpenDomain([session]);
        var branch = Child(Child(Assert.Single(model.Roots), "Documents"), "Sub");

        Assert.True(branch.IsDamaged);
        Assert.Equal("Sub/", branch.Label);
        Assert.Equal("(damaged — subfolder catalog missing)", branch.DamagedNote);
        model.UpdateStatus([branch]);
        Assert.Equal("Sub · damaged — subfolder catalog missing", model.DetailText);
        Assert.Empty(model.DetailTooltip);
    }

    [Fact]
    public void MissingSealedFileKeepsCountsAndMakesSizeUnavailable()
    {
        using var vaults = new VaultFixture();
        using var session = vaults.Open(vaults.Seal("Sample"));
        using var model = new MainViewModel();
        model.OpenDomain([session]);
        var folder = Child(Assert.Single(model.Roots), "Documents");
        var file = Child(folder, "a.txt");

        File.Delete(vaults.SealedPath(file));
        model.UpdateStatus([folder]);
        Assert.Equal("Documents · 2 folders, 2 files · Size unavailable", model.DetailText);
        Assert.Empty(model.DetailTooltip);
        model.UpdateStatus([file]);
        Assert.Equal("1 file selected", model.SelectionText);
        Assert.Equal("a.txt · Size unavailable", model.DetailText);
        Assert.Empty(model.DetailTooltip);
    }

    [Theory]
    [InlineData(1023L, "1023 bytes")]
    [InlineData(1024L, "1.0 KB")]
    [InlineData(1536L, "1.5 KB")]
    [InlineData(1048576L, "1.0 MB")]
    [InlineData(1073741824L, "1.0 GB")]
    [InlineData(1099511627776L, "1.0 TB")]
    public void FormatBytesUsesBinaryBreakpoints(long bytes, string expected)
    {
        // The formatter is private and pure. This avoids allocating a TB-size fixture
        // or changing the VM just to exercise its upper unit boundaries.
        var formatter = typeof(MainViewModel).GetMethod("FormatBytes", BindingFlags.NonPublic | BindingFlags.Static);
        Assert.NotNull(formatter);
        Assert.Equal(expected, Assert.IsType<string>(formatter.Invoke(null, [bytes])));
    }

    [Fact]
    public void SessionsForGroupsByVaultPathEvenWhenNamesMatch()
    {
        using var vaults = new VaultFixture();
        using var first = vaults.Open(vaults.Seal("One/Shared"));
        using var second = vaults.Open(vaults.Seal("Two/Shared"));
        using var model = new MainViewModel();
        model.OpenDomain([first, second]);
        var firstRoot = model.Roots[0];
        var secondRoot = model.Roots[1];

        Assert.Equal(new[] { first, second }, model.SessionsFor([]));
        Assert.Same(second, Assert.Single(model.SessionsFor([Child(secondRoot, "root.txt")])));
        Assert.Equal(new[] { first, second }, model.SessionsFor([firstRoot, secondRoot]));
        Assert.Same(first, Assert.Single(model.SessionsFor([firstRoot, Child(firstRoot, "Documents")])));
    }

    [Fact]
    public void SelectionPlansKeepWholeFileFolderAndUnmatchedScopes()
    {
        using var vaults = new VaultFixture();
        using var session = vaults.Open(vaults.Seal("Sample"));

        var file = session.ResolveSelection(["Documents/a.txt"]);
        Assert.Equal(new[] { "Documents/a.txt" }, file.Files);
        Assert.False(file.WholeTree);
        var branch = session.ResolveSelection(["Documents"]);
        Assert.Equal(3, branch.Files.Count);
        Assert.Contains("Documents/Empty", branch.Directories);
        Assert.Contains("Documents/Sub/f.txt", branch.Files);
        Assert.DoesNotContain("root.txt", branch.Files);
        var whole = session.ResolveSelection([]);
        Assert.True(whole.WholeTree);
        Assert.Equal(4, whole.Files.Count);
        var absent = session.ResolveSelection(["Missing"]);
        Assert.Equal(new[] { "Missing" }, absent.Unmatched);
        Assert.False(absent.WholeTree);
        Assert.True(absent.IsEmpty);
    }

    [Fact]
    public void ExtractionDetailsAccountForPartialResults()
    {
        using var vaults = new VaultFixture();
        using var session = vaults.Open(vaults.SealWithDamagedBranch("Damaged"));
        var plan = session.ResolveSelection(["Documents", "root.txt", "Missing"]);
        string dest = vaults.InFixture("Result");
        Directory.CreateDirectory(Path.Combine(dest, "Documents", "b.txt"));
        File.WriteAllText(Path.Combine(dest, "Documents", "a.txt"), "Existing file");

        var result = session.Extract(plan, dest, false, _ => OverwriteChoice.No, ct: TestContext.Current.CancellationToken);
        var describe = typeof(ExtractDialog).GetMethod("Describe", BindingFlags.NonPublic | BindingFlags.Static);
        Assert.NotNull(describe);
        Assert.Equal("1 exported, 1 skipped, 1 failed, 1 damaged branch skipped, 1 not found",
            Assert.IsType<string>(describe.Invoke(null, [result, plan])));
        Assert.Equal("Existing file", File.ReadAllText(Path.Combine(dest, "Documents", "a.txt")));
    }

    [Fact]
    public void BreadcrumbIdentifiesTheVaultAndTheOriginalSelectionPath()
    {
        using var vaults = new VaultFixture();
        using var first = vaults.Open(vaults.Seal("One/Shared"));
        using var second = vaults.Open(vaults.Seal("Two/Shared"));
        using var model = new MainViewModel();
        model.OpenDomain([first, second]);

        Assert.Equal("Vaults", model.BreadcrumbText);
        Assert.Null(model.BreadcrumbTooltip);

        var folder = Child(model.Roots[1], "Documents");
        model.UpdateStatus([folder]);
        Assert.Equal("Shared › Documents", model.BreadcrumbText);
        Assert.Equal($"Shared › Documents{Environment.NewLine}{second.SealedRoot}", model.BreadcrumbTooltip);

        var file = Child(Child(folder, "Sub"), "f.txt");
        model.UpdateStatus([file]);
        Assert.Equal("Shared › Documents › Sub › f.txt", model.BreadcrumbText);
        Assert.EndsWith(second.SealedRoot, model.BreadcrumbTooltip);

        model.UpdateStatus([file, model.Roots[0]]);
        Assert.Equal("2 items selected across 2 vaults", model.BreadcrumbText);
        Assert.Equal(string.Join(Environment.NewLine, new[]
        {
            "1 vault, 1 file",
            $"{second.SealedRoot} › Documents › Sub › f.txt",
            first.SealedRoot,
        }), model.BreadcrumbTooltip);

        model.Lock();
        Assert.Empty(model.BreadcrumbText);
        Assert.Null(model.BreadcrumbTooltip);
    }

    [Fact]
    public void BreadcrumbCountsVaultRootsFoldersAndFilesAcrossTheSelection()
    {
        using var vaults = new VaultFixture();
        using var first = vaults.Open(vaults.Seal("First"));
        using var second = vaults.Open(vaults.Seal("Second"));
        using var third = vaults.Open(vaults.Seal("Third"));
        using var model = new MainViewModel();
        model.OpenDomain([first, second, third]);

        var firstRoot = model.Roots[0];
        var secondRoot = model.Roots[1];
        var thirdRoot = model.Roots[2];
        var documents = Child(firstRoot, "Documents");
        var sub = Child(documents, "Sub");
        var thirdDocuments = Child(thirdRoot, "Documents");
        var firstFile = Child(documents, "a.txt");
        var thirdFile = Child(thirdDocuments, "b.txt");

        model.UpdateStatus([firstRoot, secondRoot, thirdRoot]);
        Assert.Equal("3 vaults selected", model.BreadcrumbText);
        Assert.Equal(string.Join(Environment.NewLine, new[]
        {
            "3 vaults", first.SealedRoot, second.SealedRoot, third.SealedRoot,
        }), model.BreadcrumbTooltip);

        model.UpdateStatus([documents, sub]);
        Assert.Equal("2 folders selected", model.BreadcrumbText);

        model.UpdateStatus([firstFile, Child(documents, "b.txt"), Child(sub, "f.txt"), Child(firstRoot, "root.txt")]);
        Assert.Equal("4 files selected", model.BreadcrumbText);

        model.UpdateStatus([firstFile, thirdFile]);
        Assert.Equal("2 files selected across 2 vaults", model.BreadcrumbText);

        model.UpdateStatus([documents, sub, firstFile]);
        Assert.Equal("3 items selected", model.BreadcrumbText);
        Assert.StartsWith("2 folders, 1 file", model.BreadcrumbTooltip);

        model.UpdateStatus([firstRoot, secondRoot, thirdDocuments, firstFile, thirdFile]);
        Assert.Equal("5 items selected across 3 vaults", model.BreadcrumbText);
        Assert.Equal(string.Join(Environment.NewLine, new[]
        {
            "2 vaults, 1 folder, 2 files",
            first.SealedRoot,
            second.SealedRoot,
            $"{third.SealedRoot} › Documents",
            $"{first.SealedRoot} › Documents › a.txt",
            $"{third.SealedRoot} › Documents › b.txt",
        }), model.BreadcrumbTooltip);

        model.UpdateStatus(model.Roots.SelectMany(root => new[]
        {
            root, Child(root, "Documents"), Child(Child(root, "Documents"), "a.txt"), Child(root, "root.txt"),
        }).ToArray());
        Assert.Equal("12 items selected across 3 vaults", model.BreadcrumbText);
        Assert.EndsWith("… and 2 more", model.BreadcrumbTooltip);
    }

    [Fact]
    public void FindMatchesNamesAcrossCollapsedVaultsInBrowseOrder()
    {
        using var vaults = new VaultFixture();
        using var first = vaults.Open(vaults.Seal("Primary.TXT"));
        using var second = vaults.Open(vaults.Seal("Secondary"));
        using var model = new MainViewModel();
        model.OpenDomain([first, second]);

        var matches = model.FindMatches("tXt");

        Assert.Equal(
            new[]
            {
                (first.SealedRoot, ""),
                (first.SealedRoot, "Documents/Sub/f.txt"),
                (first.SealedRoot, "Documents/a.txt"),
                (first.SealedRoot, "Documents/b.txt"),
                (first.SealedRoot, "root.txt"),
                (second.SealedRoot, "Documents/Sub/f.txt"),
                (second.SealedRoot, "Documents/a.txt"),
                (second.SealedRoot, "Documents/b.txt"),
                (second.SealedRoot, "root.txt"),
            },
            matches.Select(match => (match.Node.SealedRoot, match.Node.OrigRelPath)));

        var root = model.Roots[0];
        var documents = Child(root, "Documents");
        var sub = Child(documents, "Sub");
        Assert.Empty(matches[0].Ancestors);
        Assert.Equal(new[] { root, documents, sub }, matches[1].Ancestors);
        Assert.All(model.Roots, node => Assert.False(node.IsExpanded));
        Assert.False(documents.IsExpanded);
        Assert.False(sub.IsExpanded);
    }

    [Fact]
    public void FindUsesOriginalNamesAndReturnsNothingForEmptyOrAbsentQueries()
    {
        using var vaults = new VaultFixture();
        using var session = vaults.Open(vaults.Seal("Sample"));
        using var model = new MainViewModel();
        model.OpenDomain([session]);

        var match = Assert.Single(model.FindMatches("cuMEN"));
        Assert.Same(Child(Assert.Single(model.Roots), "Documents"), match.Node);
        Assert.Empty(model.FindMatches("Documents/a.txt"));
        Assert.Empty(model.FindMatches("unlisted"));
        Assert.Empty(model.FindMatches(string.Empty));
        Assert.Empty(model.FindMatches(null));

        model.Lock();
        Assert.Empty(model.FindMatches("Sample"));
    }

    [Fact]
    public void TemporaryStatusRevealsTheLatestSelectionWhenItClears()
    {
        using var vaults = new VaultFixture();
        using var session = vaults.Open(vaults.Seal("Sample"));
        using var model = new MainViewModel();
        model.OpenDomain([session]);
        var folder = Child(Assert.Single(model.Roots), "Documents");
        var file = Child(folder, "a.txt");
        model.UpdateStatus([folder]);
        Assert.Equal("1 folder selected", model.LeftStatus.Text);

        var message = new StatusMessage("Integrity verified · 1 min 30 sec", StatusTone.Success);
        model.SetTemporaryStatus(message);
        model.UpdateStatus([file]);

        Assert.Equal("1 file selected", model.SelectionText);
        Assert.Same(message, model.LeftStatus);
        Assert.StartsWith("a.txt", model.DetailText);

        model.SetTemporaryStatus(null);
        Assert.Equal("1 file selected", model.LeftStatus.Text);
        Assert.False(model.LeftStatus.IsSuccess);
    }

    [Fact]
    public void TemporaryStatusCanShowWithoutAnOpenVaultAndReplaceThePreviousMessage()
    {
        using var model = new MainViewModel();
        Assert.False(model.ShowStatusBar);

        model.SetTemporaryStatus(StatusMessage.Timed("Sealed 3 folders.", TimeSpan.FromSeconds(90), StatusTone.Success));
        Assert.True(model.ShowStatusBar);
        Assert.Equal("Sealed 3 folders · 1 min 30 sec", model.LeftStatus.Text);
        Assert.True(model.LeftStatus.IsSuccess);

        model.SetTemporaryStatus(StatusMessage.Timed("Unseal cancelled", TimeSpan.FromMilliseconds(340), StatusTone.Warning));
        Assert.Equal("Unseal cancelled · <1 sec", model.LeftStatus.Text);
        Assert.True(model.LeftStatus.IsWarning);
        Assert.False(model.LeftStatus.IsSuccess);

        model.SetTemporaryStatus(null);
        Assert.False(model.ShowStatusBar);
        Assert.Empty(model.LeftStatus.Text);
    }

    internal static VaultNode Child(VaultNode node, string name) =>
        Assert.Single(node.Children, child => child.Name == name);
}
