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

using System.Collections.ObjectModel;
using System.Diagnostics;
using Avalonia.Controls;
using Avalonia.Interactivity;
using Avalonia.Media;
using MangoSeal.Core;
using MangoSeal.Gui.ViewModels;

namespace MangoSeal.Gui
{
    public partial class VaultConversionDialog : Window
    {
        private static readonly IBrush OkBrush = new SolidColorBrush(Color.FromRgb(0x2E, 0x7D, 0x32));
        private static readonly IBrush BadBrush = new SolidColorBrush(Color.FromRgb(0xC6, 0x28, 0x28));
        private static readonly IBrush PendingBrush = new SolidColorBrush(Color.FromRgb(0xB0, 0x6A, 0x00));

        private readonly bool _seal;
        private readonly Action<VaultSession>? _onUnsealed;
        private readonly List<FolderChoice> _choices = new();
        private readonly ObservableCollection<TestRow> _rows = new();
        private readonly List<VaultSession> _opened = new();
        private readonly List<string> _sealedFolders = new();
        private CheckBox? _wholeFolder;
        private bool _running;
        private bool _finished;

        internal IReadOnlyList<VaultSession> OpenedVaults => _opened;
        internal IReadOnlyList<string> SealedFolders => _sealedFolders;
        public StatusMessage? CompletionStatus { get; private set; }

        private sealed record FolderChoice(string Path, VaultSession? Vault, CheckBox? Box)
        {
            public bool IsSelected => Box == null || Box.IsChecked == true;
            public string Name => System.IO.Path.GetFileName(Path);
        }

        public VaultConversionDialog() : this(Array.Empty<string>()) { }

        internal VaultConversionDialog(IReadOnlyList<string> folders, IReadOnlyList<string>? subfolders = null)
            : this(seal: true, onUnsealed: null)
        {
            if (folders.Count == 1 && subfolders is { Count: > 0 })
            {
                string parent = folders[0];
                OperationNote.Text = "Choose which folders to encrypt in place. The resulting vaults open together.";
                TargetList.Children.Add(new TextBlock
                {
                    Text = parent,
                    FontWeight = FontWeight.SemiBold,
                    TextWrapping = TextWrapping.Wrap,
                });
                if (Path.GetDirectoryName(parent) != null)
                    _wholeFolder = AddChoice(parent, "This whole folder", isChecked: false);

                TargetList.Children.Add(new TextBlock { Text = "Subfolders", FontWeight = FontWeight.SemiBold });
                foreach (string child in subfolders)
                    AddChoice(child, Path.GetFileName(child), isChecked: false);

                SelectAllButton.Content = "Select All Subfolders";
                SelectAllButton.IsVisible = true;
            }
            else
            {
                foreach (string folder in folders)
                {
                    _choices.Add(new FolderChoice(folder, Vault: null, Box: null));
                    TargetList.Children.Add(new TextBlock { Text = folder, TextWrapping = TextWrapping.Wrap });
                }
            }
            UpdateScope();
        }

        internal VaultConversionDialog(IReadOnlyList<VaultSession> vaults, IReadOnlyList<VaultSession> selected,
            Action<VaultSession> onUnsealed) : this(seal: false, onUnsealed)
        {
            foreach (VaultSession vault in vaults)
                AddChoice(vault.SealedRoot, vault.SealedRoot, selected.Contains(vault), vault);

            SelectAllButton.IsVisible = vaults.Count > 1;
            UpdateScope();
        }

        private CheckBox AddChoice(string path, string label, bool isChecked, VaultSession? vault = null)
        {
            var toggle = new CheckBox
            {
                Content = new TextBlock { Text = label, TextWrapping = TextWrapping.Wrap },
                IsChecked = isChecked,
            };
            ToolTip.SetTip(toggle, path);
            _choices.Add(new FolderChoice(path, vault, toggle));
            TargetList.Children.Add(toggle);
            toggle.IsCheckedChanged += (_, _) => OnChoiceChanged(toggle);
            return toggle;
        }

        private void OnChoiceChanged(CheckBox changed)
        {
            // A whole-folder seal already includes its subfolders.
            if (_wholeFolder != null && changed.IsChecked == true)
            {
                if (changed == _wholeFolder)
                {
                    foreach (FolderChoice choice in _choices)
                        if (choice.Box is CheckBox box && box != _wholeFolder)
                            box.IsChecked = false;
                }
                else
                {
                    _wholeFolder.IsChecked = false;
                }
            }
            UpdateScope();
        }

        private VaultConversionDialog(bool seal, Action<VaultSession>? onUnsealed)
        {
            InitializeComponent();
            _seal = seal;
            _onUnsealed = onUnsealed;
            Title = seal ? "Seal Folders" : "Unseal in Place";
            ActionButton.Content = seal ? "Seal in Place" : "Unseal in Place";
            OperationNote.Text = seal
                ? "Encrypt these folders in place and open the new vaults together when finished."
                : "The selected vaults will become ordinary, unencrypted folders at the listed paths. The working copy also contains decrypted files.";
            SelectAllButton.IsVisible = false;
            PasswordsPanel.IsVisible = seal;
            ResultsList.ItemsSource = _rows;
            if (seal)
                Opened += (_, _) => (_choices.FirstOrDefault()?.Box as Control ?? PasswordInput).Focus();
            Closing += OnClosing;
        }

        private void UpdateScope()
        {
            int count = _choices.Count(choice => choice.IsSelected);
            ScopeLabel.Text = count == 0
                ? (_seal ? "Select folders to seal" : "Select vaults to unseal")
                : $"{(_seal ? "Seal" : "Unseal")} {count:n0} {(_seal ? "folder" : "vault")}{Plural(count)} in place";
            ActionButton.IsEnabled = count > 0;
            SelectAllButton.IsEnabled = _choices.Any(choice => choice.Box != _wholeFolder && !choice.IsSelected);
        }

        private void OnSelectAll(object? sender, RoutedEventArgs e)
        {
            foreach (FolderChoice choice in _choices)
                if (choice.Box is CheckBox box && box != _wholeFolder)
                    box.IsChecked = true;
        }

        private async void OnAction(object? sender, RoutedEventArgs e)
        {
            if (_running)
                return;
            if (_finished)
            {
                Close();
                return;
            }

            FolderChoice[] targets = _choices.Where(choice => choice.IsSelected).ToArray();
            if (targets.Length == 0)
                return;

            for (int i = 0; i < targets.Length; i++)
            for (int j = i + 1; j < targets.Length; j++)
            {
                if (VaultSession.IsInsideVault(targets[i].Path, targets[j].Path) ||
                    VaultSession.IsInsideVault(targets[j].Path, targets[i].Path))
                {
                    PromptError.Text = "Choose folders that do not contain one another.";
                    PromptError.IsVisible = true;
                    return;
                }
            }

            string password = PasswordInput.Text ?? string.Empty;
            if (_seal && (password.Length == 0 || password != ConfirmPasswordInput.Text))
            {
                PromptError.Text = password.Length == 0 ? "Enter a password." : "The passwords do not match.";
                PromptError.IsVisible = true;
                return;
            }

            _running = true;
            ClearPasswords();
            SetupPanel.IsVisible = false;
            ProgressPanel.IsVisible = true;
            CancelButton.IsVisible = false;
            ActionButton.Content = "Close";
            ActionButton.IsEnabled = false;
            Bar.Maximum = targets.Length;

            Task work = RunAsync(targets, password);
            password = string.Empty;
            await work;
        }

        private async Task RunAsync(FolderChoice[] targets, string password)
        {
            var timer = Stopwatch.StartNew();
            var failures = new Dictionary<FolderChoice, string>();
            for (int i = 0; i < targets.Length; i++)
            {
                FolderChoice target = targets[i];
                ProgressLine.Text = $"Checking {Heading(target, i, targets.Length)}";
                try
                {
                    await Task.Run(() =>
                    {
                        if (_seal)
                            VaultLifecycle.ValidateSealTarget(target.Path);
                        else
                            target.Vault!.ValidateUnsealTarget();
                    });
                }
                catch (Exception ex)
                {
                    failures.Add(target, ex.Message);
                }
                Bar.Value = i + 1;
            }

            if (failures.Count > 0)
            {
                foreach (FolderChoice target in targets)
                {
                    if (failures.TryGetValue(target, out string? error))
                        AddRow(target, "✗", "Failed", error, BadBrush);
                    else
                        AddPending(target);
                }
                Finish($"Preflight failed. {Summary(0, targets.Length)}", timer.Elapsed, StatusTone.Error);
                return;
            }

            Bar.Value = 0;
            bool needsAttention = false;
            for (int i = 0; i < targets.Length; i++)
            {
                FolderChoice target = targets[i];
                string head = Heading(target, i, targets.Length);
                ProgressLine.Text = $"Preparing {head}";
                bool active = true;
                var progress = new Progress<VaultConversionProgress>(update =>
                {
                    if (!active)
                        return;
                    string phase = update.Phase switch
                    {
                        VaultConversionPhase.Verifying => "Verifying",
                        VaultConversionPhase.Committing => "Replacing",
                        _ => _seal ? "Encrypting" : "Decrypting",
                    };
                    string files = update.FilesDone == 0 ? "" : $" · {update.FilesDone:n0} files";
                    ProgressLine.Text = $"{phase} {head}{files}";
                });

                VaultConversionResult result;
                try
                {
                    result = await Task.Run(() => _seal
                        ? VaultLifecycle.Seal(target.Path, password, progress)
                        : target.Vault!.UnsealInPlace(progress));
                }
                catch (Exception ex)
                {
                    active = false;
                    AddRow(target, "✗", "Failed", ex.Message, BadBrush);
                    foreach (FolderChoice pending in targets.Skip(i + 1))
                        AddPending(pending);
                    Finish($"Conversion stopped. {Summary(i, targets.Length)}", timer.Elapsed, StatusTone.Error);
                    return;
                }

                active = false;
                Bar.Value = i + 1;
                string? openError = null;
                if (_seal)
                {
                    _sealedFolders.Add(target.Path);
                    ProgressLine.Text = $"Opening {head}";
                    try
                    {
                        _opened.Add(await Task.Run(() => VaultSession.Open(target.Path, password)));
                    }
                    catch (Exception ex)
                    {
                        openError = $"Open the sealed vault again. {ex.Message}";
                    }
                }
                else
                {
                    _onUnsealed!(target.Vault!);
                }

                string? backup = result.RetainedBackup == null ? null
                    : $"{(_seal ? "Unencrypted original" : "Encrypted original")} retained at {result.RetainedBackup}";
                string detail = string.Join("\n", new[] { openError, backup }.Where(text => text != null));
                bool warning = detail.Length != 0;
                needsAttention |= warning;
                AddRow(target, warning ? "!" : "✓", _seal ? "Sealed" : "Unsealed",
                    detail, warning ? PendingBrush : OkBrush);
            }

            Finish(Summary(targets.Length, targets.Length), timer.Elapsed,
                needsAttention ? StatusTone.Warning : StatusTone.Success);
        }

        private static string Heading(FolderChoice target, int index, int count) =>
            $"“{target.Name}” ({index + 1:n0} of {count:n0})";

        private string Summary(int complete, int count) =>
            $"{(_seal ? "Sealed" : "Unsealed")} {complete:n0} of {count:n0} {(_seal ? "folder" : "vault")}{Plural(count)}.";

        private void Finish(string summary, TimeSpan elapsed, StatusTone tone)
        {
            CompletionStatus = StatusMessage.Timed(summary, elapsed, tone);
            ProgressLine.Text = summary;
            _finished = true;
            _running = false;
            ActionButton.IsCancel = true;
            ActionButton.IsEnabled = true;
            ActionButton.Focus();
        }

        private void AddPending(FolderChoice target) => AddRow(target, "—", "Pending", "", PendingBrush);

        private void AddRow(FolderChoice target, string glyph, string outcome, string detail, IBrush brush)
        {
            string text = detail.Length == 0 ? target.Path : $"{target.Path}\n{detail}";
            _rows.Add(new TestRow(target.Name, glyph, outcome, text, brush));
        }

        private void ClearPasswords()
        {
            PasswordInput.Clear();
            ConfirmPasswordInput.Clear();
        }

        private void OnCancel(object? sender, RoutedEventArgs e) => Close();

        private void OnClosing(object? sender, WindowClosingEventArgs e)
        {
            if (_running)
                e.Cancel = true;
            else
                ClearPasswords();
        }

        private static string Plural(int n) => n == 1 ? "" : "s";
    }
}
