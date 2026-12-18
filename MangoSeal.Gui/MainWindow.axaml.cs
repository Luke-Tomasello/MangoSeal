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

using System.Linq;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Platform.Storage;
using Avalonia.Threading;
using Avalonia.VisualTree;
using MangoSeal.Core;
using MangoSeal.Gui.ViewModels;

namespace MangoSeal.Gui
{
    // Code-behind owns the UI-bound pieces (folder picker, modal unlock, window events); the view model
    // owns the active vault state. InitializeComponent() is generated from the axaml.
    public partial class MainWindow : Window
    {
        private static readonly string StartupCommand = OperatingSystem.IsWindows() ? "MangoSeal.Gui.exe" : "MangoSeal.Gui";
        private static string StartupUsage => $"{StartupCommand} <path-or-glob> [<path-or-glob> ...] [--password <value>]";

        private readonly MainViewModel _vm = new();
        private IDisposable? _statusExpiry;
        private IReadOnlyList<VaultMatch> _findMatches = Array.Empty<VaultMatch>();
        private int _findIndex = -1;
        private bool _changingVaults;

        public MainWindow()
        {
            InitializeComponent();
            DataContext = _vm;
            Closing += OnClosing;
        }

        // Pick one or more sealed folders, then unlock them as a set in a modal dialog that owns the
        // candidates end to end. Whatever is selected IS the new domain: the dialog returns the full set
        // of live sessions only once all are open, and the current domain is replaced only then. A
        // cancelled picker, a cancelled/closed dialog, or a partial unlock the user backs out of all
        // leave the current domain exactly as it was.
        private async void OnOpenVault(object? sender, RoutedEventArgs e)
        {
            if (_changingVaults)
                return;

            var paths = await PickFoldersAsync("Choose one or more sealed MangoSeal folders");
            if (paths.Count > 0)
                await OpenVaultsAsync(paths);
        }

        private async Task<IReadOnlyList<string>> PickFoldersAsync(string title)
        {
            var folders = await StorageProvider.OpenFolderPickerAsync(new FolderPickerOpenOptions
            {
                Title = title,
                AllowMultiple = true,
            });
            var comparer = OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;
            return folders.Select(folder => folder.TryGetLocalPath())
                .OfType<string>()
                .Select(path => Path.TrimEndingDirectorySeparator(Path.GetFullPath(path)))
                .Distinct(comparer)
                .ToArray();
        }

        internal async Task OpenFromArgumentsAsync(string[] args)
        {
            IReadOnlyList<string> paths;
            string? password;
            IsEnabled = false;
            try
            {
                (paths, password) = await Task.Run(() => ParseStartupArguments(args));
            }
            catch (ArgumentException ex)
            {
                _vm.Status = $"{ex.Message}\n{StartupUsage}";
                return;
            }
            finally
            {
                // The desktop lifetime keeps this array. Release its argument references after parsing.
                Array.Clear(args);
                IsEnabled = true;
            }

            if (!IsVisible)
                return;

            Task open = OpenVaultsAsync(paths, password);
            password = null;
            await open;
        }

        private static (IReadOnlyList<string> Paths, string? Password) ParseStartupArguments(string[] args)
        {
            var paths = new List<string>();
            string? password = null;
            bool readOptions = true;
            for (int i = 0; i < args.Length; i++)
            {
                string arg = args[i];
                if (readOptions && arg == "--")
                {
                    readOptions = false;
                    continue;
                }

                if (!readOptions || !IsSwitch(arg))
                {
                    int previousCount = paths.Count;
                    try
                    {
                        if (arg.IndexOfAny(['*', '?']) >= 0)
                            paths.AddRange(VaultSession.MatchVaultFolders(arg));
                        else
                            paths.Add(Path.TrimEndingDirectorySeparator(Path.GetFullPath(arg)));
                    }
                    catch (Exception ex) when (ex is ArgumentException or IOException or UnauthorizedAccessException or NotSupportedException)
                    {
                        throw new ArgumentException("Unable to read the vault location.");
                    }

                    if (paths.Count == previousCount)
                        throw new ArgumentException($"No sealed vaults match “{arg}”.");

                    continue;
                }

                string value;
                if (arg == "--password")
                {
                    if (++i == args.Length || IsSwitch(args[i]))
                        throw new ArgumentException("--password requires a value.");

                    value = args[i];
                }
                else if (arg.StartsWith("--password=", StringComparison.Ordinal))
                {
                    value = arg["--password=".Length..];
                }
                else
                {
                    throw new ArgumentException("Unknown startup option.");
                }

                if (value.Length == 0)
                    throw new ArgumentException("--password requires a value.");
                if (password != null)
                    throw new ArgumentException("Supply --password once for the selected vaults.");

                password = value;
            }

            if (paths.Count == 0)
                throw new ArgumentException("Supply at least one vault folder.");

            var comparer = OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;
            return (paths.Distinct(comparer).ToArray(), password);

            static bool IsSwitch(string value) => value.Length > 1 && value[0] == '-';
        }

        private async Task OpenVaultsAsync(IReadOnlyList<string> paths, string? password = null)
        {
            var dialog = new DomainUnlockDialog(paths, password);
            password = null;
            IReadOnlyList<VaultSession>? sessions = await dialog.ShowDialog<IReadOnlyList<VaultSession>?>(this);
            if (sessions == null || sessions.Count == 0)
                return;                 // cancelled or closed: stay on the current domain

            _vm.OpenDomain(sessions);   // success: lock the old domain and show the new set together
            FindInput.Clear();
        }

        private void OnCloseVaults(object? sender, RoutedEventArgs e)
        {
            if (_changingVaults)
                return;

            _vm.Lock();
            FindInput.Clear();
        }

        private void OnExit(object? sender, RoutedEventArgs e) => Close();

        private void OnFind(object? sender, RoutedEventArgs e)
        {
            FindInput.Focus();
            FindInput.SelectAll();
        }

        private void OnSelectAll(object? sender, RoutedEventArgs e) => Tree.SelectAll();

        private void OnClearSelection(object? sender, RoutedEventArgs e) => Tree.UnselectAll();

        private async void OnTutorial(object? sender, RoutedEventArgs e) =>
            await HelpDialog.FromResource("MangoSeal Tutorial", "Tutorial.txt").ShowDialog(this);

        private async void OnWhatsNew(object? sender, RoutedEventArgs e) =>
            await HelpDialog.FromResource("What's New", "WhatsNew.txt").ShowDialog(this);

        private async void OnCommandline(object? sender, RoutedEventArgs e)
        {
            string text = $"""
                {StartupUsage}

                {StartupCommand} "Vaults/Photos" "Vaults/Work Records"
                {StartupCommand} "Vaults/Documents*" --password "example password"

                Quote paths with spaces and patterns containing * or ? in the folder name.

                Use --password only in a trusted environment. Your shell history can reveal the password.
                Omit --password to use the masked unlock prompt.
                """;
            await new HelpDialog("Command-line Options", text).ShowDialog(this);
        }

        private async void OnSupport(object? sender, RoutedEventArgs e) =>
            await new HelpDialog("Support MangoSeal",
                "MangoSeal is free and open source. If it's useful to you, a tip helps support development.",
                showSupportLinks: true).ShowDialog(this);

        private async void OnAbout(object? sender, RoutedEventArgs e) => await new AboutDialog().ShowDialog(this);

        private void OnClosing(object? sender, WindowClosingEventArgs e)
        {
            if (_changingVaults)
            {
                e.Cancel = true;
                return;
            }

            _statusExpiry?.Dispose();
            _vm.Dispose();
        }

        private void ShowTemporaryStatus(StatusMessage? message)
        {
            if (message == null || !IsVisible)
                return;

            _statusExpiry?.Dispose();
            _vm.SetTemporaryStatus(message);
            // Give the notice room even when the selected item has a long detail string.
            StatusPanes.ColumnDefinitions[0].Width = new GridLength(3, GridUnitType.Star);
            StatusPanes.ColumnDefinitions[2].Width = new GridLength(2, GridUnitType.Star);
            _statusExpiry = DispatcherTimer.RunOnce(() =>
            {
                _statusExpiry = null;
                _vm.SetTemporaryStatus(null);
                StatusPanes.ColumnDefinitions[0].Width = new GridLength(1, GridUnitType.Star);
                StatusPanes.ColumnDefinitions[2].Width = GridLength.Auto;
            }, TimeSpan.FromSeconds(5), DispatcherPriority.Background);
        }

        private void OnFindTextChanging(object? sender, TextChangingEventArgs e)
        {
            _findMatches = _vm.FindMatches(FindInput.Text);
            FindPrev.IsEnabled = FindNext.IsEnabled = _findMatches.Count > 0;
            UpdateFindCount();
        }

        private void UpdateFindCount()
        {
            _findIndex = -1;
            if (Tree.SelectedItems.Count == 1 && Tree.SelectedItem is VaultNode selected)
            {
                for (int i = 0; i < _findMatches.Count; i++)
                {
                    if (ReferenceEquals(_findMatches[i].Node, selected))
                    {
                        _findIndex = i;
                        break;
                    }
                }
            }

            FindCount.Text = _findMatches.Count switch
            {
                0 => string.IsNullOrEmpty(FindInput.Text) ? string.Empty : "No matches",
                int count when _findIndex >= 0 => $"{_findIndex + 1:n0} of {count:n0}",
                1 => "1 match",
                int count => $"{count:n0} matches",
            };
        }

        private void OnFindKeyDown(object? sender, KeyEventArgs e)
        {
            if (e.Key != Key.Enter)
                return;

            e.Handled = true;
            JumpToMatch(previous: (e.KeyModifiers & KeyModifiers.Shift) != 0);
        }

        private void OnFindPrev(object? sender, RoutedEventArgs e) => JumpToMatch(previous: true);

        private void OnFindNext(object? sender, RoutedEventArgs e) => JumpToMatch(previous: false);

        private void JumpToMatch(bool previous)
        {
            int count = _findMatches.Count;
            if (count == 0)
                return;

            int nextIndex = previous
                ? (_findIndex <= 0 ? count - 1 : _findIndex - 1)
                : (_findIndex + 1) % count;

            VaultMatch match = _findMatches[nextIndex];
            foreach (VaultNode ancestor in match.Ancestors)
            {
                // A row created during layout reads the model value. A realized row needs its
                // expansion set directly because the in-memory browse nodes do not notify.
                ancestor.IsExpanded = true;
                if (Tree.TreeContainerFromItem(ancestor) is TreeViewItem row)
                    row.SetCurrentValue(TreeViewItem.IsExpandedProperty, true);
            }

            Tree.SelectedItem = match.Node;
            // The breadcrumb can change height with the selection. Reveal the row after layout.
            Tree.UpdateLayout();
            Tree.TreeContainerFromItem(match.Node)?.BringIntoView();
        }

        private void OnTreeSelectionChanged(object? sender, SelectionChangedEventArgs e)
        {
            _vm.UpdateStatus(SelectedNodes());
            UpdateFindCount();
        }

        // Right-click: Avalonia doesn't select a row on right-click, so if the row under the pointer
        // isn't already in the selection, make it the whole selection - the context menu then acts on
        // an obvious target rather than on an unrelated earlier selection.
        private void OnTreeContextRequested(object? sender, ContextRequestedEventArgs e)
        {
            if (e.Source is Control c)
            {
                TreeViewItem? row = c.FindAncestorOfType<TreeViewItem>();
                if (row?.DataContext is VaultNode node &&
                    (Tree.SelectedItems == null || !Tree.SelectedItems.Contains(node)))
                {
                    Tree.SelectedItem = node;
                }
            }
        }

        // Check the tree selection, or all open vaults when the selection is empty.
        // The dialog checks files off the UI thread and reports one result per vault.
        private void OnTestQuick(object? sender, RoutedEventArgs e) => RunTest(quick: true);
        private void OnTestFull(object? sender, RoutedEventArgs e) => RunTest(quick: false);

        private async void RunTest(bool quick)
        {
            List<VaultNode> selected = SelectedNodes();
            IReadOnlyList<VaultSession> sessions = _vm.SessionsFor(selected);
            if (sessions.Count == 0)
                return;

            var dialog = new TestDialog(sessions, quick, selected);
            await dialog.ShowDialog(this);
            ShowTemporaryStatus(dialog.CompletionStatus);
        }

        // Export the selection or every open vault if nothing is selected. The destination gets
        // a distinct subfolder for each vault, even when two vaults share the same name.
        // Selecting a vault's root exports the whole vault. The dialog handles progress, overwrite
        // prompts and results while the sessions stay open.
        private async void OnExport(object? sender, RoutedEventArgs e)
        {
            List<VaultNode> selected = SelectedNodes();
            IReadOnlyList<VaultSession> sessions = _vm.SessionsFor(selected);
            if (sessions.Count == 0)
                return;

            IReadOnlyList<IStorageFolder> folders = await StorageProvider.OpenFolderPickerAsync(
                new FolderPickerOpenOptions
                {
                    Title = "Choose where to export (each vault gets its own subfolder here)",
                    AllowMultiple = false,
                });
            if (folders.Count == 0)
                return;

            string? destRoot = folders[0].TryGetLocalPath();
            if (string.IsNullOrEmpty(destRoot))
                return;

            var jobs = new List<ExtractJob>();
            var usedNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (VaultSession s in sessions)
            {
                bool wholeTree = selected.Count == 0;
                var only = new List<string>();
                if (!wholeTree)
                {
                    foreach (VaultNode node in selected)
                    {
                        if (node.SealedRoot != s.SealedRoot)
                            continue;
                        if (node.OrigRelPath.Length == 0) { wholeTree = true; break; }
                        only.Add(node.OrigRelPath);
                    }
                }

                // Give each vault a distinct subfolder even when two share a folder name.
                string name = s.Name;
                for (int k = 2; !usedNames.Add(name); k++)
                    name = $"{s.Name} ({k})";

                jobs.Add(new ExtractJob(
                    s,
                    wholeTree ? System.Array.Empty<string>() : only.Distinct().ToList(),
                    System.IO.Path.Combine(destRoot, name)));
            }

            var dialog = new ExtractDialog(jobs);
            await dialog.ShowDialog(this);
            ShowTemporaryStatus(dialog.CompletionStatus);
        }

        private async void OnChangePassword(object? sender, RoutedEventArgs e)
        {
            if (_changingVaults)
                return;

            var targets = _vm.SessionsFor(SelectedNodes());
            if (targets.Count == 0)
                return;

            _changingVaults = true;
            try
            {
                var dialog = new ChangePasswordDialog(targets, ReplaceVaultSession);
                await dialog.ShowDialog(this);
                ShowTemporaryStatus(dialog.CompletionStatus);
            }
            finally
            {
                _changingVaults = false;
            }
        }

        private async void OnSealFolders(object? sender, RoutedEventArgs e)
        {
            if (_changingVaults)
                return;

            _changingVaults = true;
            try
            {
                var folders = await PickFoldersAsync("Choose folders to seal or their common parent");
                if (folders.Count == 0)
                    return;

                var subfolders = folders.Count == 1
                    ? await Task.Run(() => VaultLifecycle.GetPlainSubfolders(folders[0]))
                    : Array.Empty<string>();
                var dialog = new VaultConversionDialog(folders, subfolders);
                await dialog.ShowDialog(this);
                if (dialog.OpenedVaults.Count > 0)
                {
                    _vm.OpenDomain(dialog.OpenedVaults);
                    FindInput.Clear();
                }
                else if (dialog.SealedFolders.Count > 0)
                {
                    // If opening a new vault fails, retain any previous sessions whose folders still exist.
                    foreach (VaultSession vault in _vm.SessionsFor(Array.Empty<VaultNode>()))
                    {
                        if (dialog.SealedFolders.Any(folder => VaultSession.IsInsideVault(folder, vault.SealedRoot)))
                            ReplaceVaultSession(vault, null);
                    }
                }
                ShowTemporaryStatus(dialog.CompletionStatus);
            }
            catch (Exception ex)
            {
                await new HelpDialog("Seal Folders", ex.Message).ShowDialog(this);
            }
            finally
            {
                _changingVaults = false;
            }
        }

        private async void OnUnsealVaults(object? sender, RoutedEventArgs e)
        {
            if (_changingVaults)
                return;

            var vaults = _vm.SessionsFor(Array.Empty<VaultNode>());
            if (vaults.Count == 0)
                return;
            var nodes = SelectedNodes();
            var selected = nodes.Count == 0 && vaults.Count > 1
                ? Array.Empty<VaultSession>()
                : _vm.SessionsFor(nodes);

            _changingVaults = true;
            try
            {
                var dialog = new VaultConversionDialog(vaults, selected, vault => ReplaceVaultSession(vault, null));
                await dialog.ShowDialog(this);
                ShowTemporaryStatus(dialog.CompletionStatus);
            }
            finally
            {
                _changingVaults = false;
            }
        }

        private void ReplaceVaultSession(VaultSession previous, VaultSession? replacement)
        {
            Tree.UnselectAll();
            FindInput.Clear();
            _vm.ReplaceSession(previous, replacement);
        }

        private List<VaultNode> SelectedNodes()
        {
            var selected = new List<VaultNode>();
            if (Tree.SelectedItems != null)
                foreach (object? item in Tree.SelectedItems)
                    if (item is VaultNode node)
                        selected.Add(node);
            return selected;
        }
    }
}
