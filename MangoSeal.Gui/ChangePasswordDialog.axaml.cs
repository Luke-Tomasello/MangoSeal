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
    public partial class ChangePasswordDialog : Window
    {
        private static readonly IBrush OkBrush = new SolidColorBrush(Color.FromRgb(0x2E, 0x7D, 0x32));
        private static readonly IBrush BadBrush = new SolidColorBrush(Color.FromRgb(0xC6, 0x28, 0x28));
        private static readonly IBrush PendingBrush = new SolidColorBrush(Color.FromRgb(0xB0, 0x6A, 0x00));

        private readonly IReadOnlyList<VaultSession> _targets;
        private readonly Action<VaultSession, VaultSession?> _replaceSession;
        private readonly ObservableCollection<TestRow> _rows = new();
        private bool _running;
        private bool _finished;

        public StatusMessage? CompletionStatus { get; private set; }

        public ChangePasswordDialog() : this(Array.Empty<VaultSession>(), (_, replacement) => replacement?.Dispose()) { }

        internal ChangePasswordDialog(IReadOnlyList<VaultSession> targets, Action<VaultSession, VaultSession?> replaceSession)
        {
            InitializeComponent();
            _targets = targets;
            _replaceSession = replaceSession;

            bool needsUpgrade = targets.Any(vault => !vault.UsesWrappedKey);
            FastOption.IsEnabled = !needsUpgrade;
            if (needsUpgrade)
                RotateOption.IsChecked = true;
            UpgradeNotice.IsVisible = needsUpgrade;
            FastOption.IsCheckedChanged += (_, _) => UpdateOperation();
            RotateOption.IsCheckedChanged += (_, _) => UpdateOperation();
            UpdateOperation();

            VaultPaths.Text = string.Join("\n", targets.Select(vault => vault.SealedRoot));
            ResultsList.ItemsSource = _rows;
            Opened += (_, _) => CurrentPasswordInput.Focus();
            Closing += OnClosing;
        }

        private void UpdateOperation()
        {
            bool rotate = RotateOption.IsChecked == true;
            string operation = rotate ? "Rotate the key for" : "Change the password for";
            ScopeLabel.Text = $"{operation} {_targets.Count:n0} vault{Plural(_targets.Count)}";
            ActionButton.Content = rotate ? "Rotate Vault Key" : "Change Password";
            KeepPasswordHint.IsVisible = rotate;
            PromptError.IsVisible = false;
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

            bool rotate = RotateOption.IsChecked == true;
            string current = CurrentPasswordInput.Text ?? string.Empty;
            string next = NewPasswordInput.Text ?? string.Empty;
            if (current.Length == 0 || (!rotate && next.Length == 0))
            {
                ShowPromptError(rotate ? "Enter your current password." : "Enter your current and new passwords.");
                return;
            }
            if (next != (ConfirmPasswordInput.Text ?? string.Empty))
            {
                ShowPromptError("The new passwords do not match.");
                return;
            }
            if (rotate && next.Length == 0)
                next = current;

            _running = true;
            ClearPasswords();
            PasswordPanel.IsVisible = false;
            ProgressPanel.IsVisible = true;
            CancelButton.IsVisible = false;
            ActionButton.Content = "Close";
            ActionButton.IsEnabled = false;
            Bar.Maximum = _targets.Count;

            Task work = RunBatchAsync(current, next, rotate);
            current = next = string.Empty;
            await work;
        }

        private async Task RunBatchAsync(string current, string next, bool rotate)
        {
            var elapsed = Stopwatch.StartNew();
            var validationErrors = new Dictionary<VaultSession, string>();
            for (int i = 0; i < _targets.Count; i++)
            {
                VaultSession vault = _targets[i];
                ProgressLine.Text = $"Checking “{vault.Name}” ({i + 1:n0} of {_targets.Count:n0})";
                try
                {
                    await Task.Run(() =>
                    {
                        if (rotate)
                            VaultRekey.ValidateTarget(vault.SealedRoot, current);
                        else
                            VaultPasswords.ValidateTarget(vault.SealedRoot, current);
                    });
                }
                catch (Exception ex)
                {
                    validationErrors.Add(vault, ex.Message);
                }
                Bar.Value = i + 1;
            }

            if (validationErrors.Count > 0)
            {
                foreach (VaultSession vault in _targets)
                {
                    if (validationErrors.TryGetValue(vault, out string? problem))
                        AddRow(vault, "✗", "Failed", problem, BadBrush);
                    else
                        AddPending(vault);
                }
                Finish($"Validation failed. {CountChanged(0, rotate)}", elapsed.Elapsed, StatusTone.Error);
                return;
            }

            Bar.Value = 0;
            int changed = 0;
            bool needsAttention = false;
            for (int i = 0; i < _targets.Count; i++)
            {
                VaultSession vault = _targets[i];
                string head = $"“{vault.Name}” ({i + 1:n0} of {_targets.Count:n0})";
                ProgressLine.Text = rotate ? $"Preparing {head}" : $"Changing password for {head}";
                bool active = true;
                var progress = new Progress<RekeyProgress>(update =>
                {
                    if (!active)
                        return;

                    string phase = update.Phase switch
                    {
                        RekeyPhase.Reencrypting => "Re-encrypting",
                        RekeyPhase.Verifying => "Verifying",
                        _ => "Replacing"
                    };
                    string files = update.TotalFiles > 0
                        ? $" · {update.FilesDone:n0} / {update.TotalFiles:n0} files"
                        : update.FilesDone > 0 ? $" · {update.FilesDone:n0} files" : string.Empty;
                    ProgressLine.Text = $"{phase} {head}{files}";
                });

                RekeyResult result;
                try
                {
                    result = await Task.Run(() =>
                    {
                        if (rotate)
                            return VaultRekey.RotateKey(vault.SealedRoot, current, next, upgradeLegacy: true, progress);
                        return VaultPasswords.ChangePassword(vault.SealedRoot, current, next);
                    });
                }
                catch (Exception ex)
                {
                    active = false;
                    if (!Directory.Exists(vault.SealedRoot))
                        _replaceSession(vault, null);

                    AddRow(vault, "✗", "Failed", ex.Message, BadBrush);
                    foreach (VaultSession pending in _targets.Skip(i + 1))
                        AddPending(pending);
                    string stopped = rotate ? "Key rotation stopped." : "Password change stopped.";
                    Finish($"{stopped} {CountChanged(changed, rotate)}", elapsed.Elapsed, StatusTone.Error);
                    return;
                }

                active = false;
                changed++;
                Bar.Value = changed;
                string? problemReopening = null;
                if (rotate)
                {
                    ProgressLine.Text = $"Reopening {head}";
                    VaultSession? reopened = null;
                    try
                    {
                        reopened = await Task.Run(() => VaultSession.Open(vault.SealedRoot, next));
                    }
                    catch (Exception ex)
                    {
                        problemReopening = $"Open this vault again with its current password. {ex.Message}";
                    }

                    _replaceSession(vault, reopened);
                }

                string? backup = result.RetainedBackup == null ? null
                    : $"Previous {(rotate ? "vault" : "key record")} retained at {result.RetainedBackup}";
                string detail = string.Join("\n", new[] { problemReopening, backup }.Where(text => text != null));
                bool warning = detail.Length > 0;
                needsAttention |= warning;
                AddRow(vault, warning ? "!" : "✓", rotate ? "Rotated" : "Changed", detail, warning ? PendingBrush : OkBrush);
            }

            Finish(CountChanged(changed, rotate), elapsed.Elapsed, needsAttention ? StatusTone.Warning : StatusTone.Success);
        }

        private string CountChanged(int changed, bool rotate)
        {
            string verb = rotate ? "Rotated keys for" : "Changed";
            return $"{verb} {changed:n0} of {_targets.Count:n0} vault{Plural(_targets.Count)}.";
        }

        private void Finish(string summary, TimeSpan duration, StatusTone tone)
        {
            CompletionStatus = StatusMessage.Timed(summary, duration, tone);
            ProgressLine.Text = summary;
            _finished = true;
            _running = false;
            ActionButton.IsCancel = true;
            ActionButton.IsEnabled = true;
            ActionButton.Focus();
        }

        private void AddPending(VaultSession vault) => AddRow(vault, "—", "Pending", string.Empty, PendingBrush);

        private void AddRow(VaultSession vault, string glyph, string outcome, string detail, IBrush brush)
        {
            string pathAndDetail = detail.Length == 0 ? vault.SealedRoot : $"{vault.SealedRoot}\n{detail}";
            _rows.Add(new TestRow(vault.Name, glyph, outcome, pathAndDetail, brush));
        }

        private void ShowPromptError(string message)
        {
            PromptError.Text = message;
            PromptError.IsVisible = true;
        }

        private void ClearPasswords()
        {
            CurrentPasswordInput.Clear();
            NewPasswordInput.Clear();
            ConfirmPasswordInput.Clear();
        }

        private void OnCancel(object? sender, RoutedEventArgs e)
        {
            if (!_running)
                Close();
        }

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
