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
using System.ComponentModel;
using System.Linq;
using System.Runtime.CompilerServices;
using Avalonia.Controls;
using Avalonia.Interactivity;
using MangoSeal.Core;

namespace MangoSeal.Gui
{
    // Modal unlock for a whole DOMAIN - the one or several vaults picked together. It owns every
    // candidate end to end: it names each folder, takes one password, tries it against every still-
    // locked vault off the UI thread, and shows per-vault status. A vault that rejects the password
    // (a different one) stays listed so the user can type its password and Unlock again; a vault that
    // can't be read at all (locked/moved/not a vault) is flagged and can only be resolved by Cancel.
    // It closes with the full set of live sessions only once ALL are open, or with null on cancel, so
    // the window it sits over keeps its active domain untouched until the new set is fully ready. The
    // password is read per attempt and never stored.
    public partial class DomainUnlockDialog : Window
    {
        private readonly ObservableCollection<VaultRow> _rows = new();
        private bool _busy;
        private bool _closed;      // dialog went away mid-unlock; discard whatever comes back
        private bool _handedOff;   // sessions returned to the caller; don't dispose them on close

        // Parameterless ctor for the XAML tooling; the real one supplies the selected paths.
        public DomainUnlockDialog() : this(new List<string>()) { }

        public DomainUnlockDialog(IReadOnlyList<string> paths) : this(paths, null) { }

        internal DomainUnlockDialog(IReadOnlyList<string> paths, string? startupPassword)
        {
            InitializeComponent();

            foreach (string p in paths)
                _rows.Add(new VaultRow(p));
            VaultList.ItemsSource = _rows;

            Heading.Text = paths.Count == 1 ? "Unlock vault" : $"Unlock {paths.Count} vaults";
            StatusText.Text = paths.Count == 1
                ? "Enter the vault's password."
                : $"Enter a password — it will be tried on all {paths.Count} vaults. Any that use a different password you can unlock next.";

            Closing += OnClosing;
            if (startupPassword == null)
            {
                Opened += (_, _) => PasswordInput.Focus();
            }
            else
            {
                PasswordInput.IsVisible = UnlockButton.IsVisible = false;
                StatusText.Text = "Unlocking…";
                Opened += UnlockOnOpen;
            }

            async void UnlockOnOpen(object? sender, EventArgs e)
            {
                Opened -= UnlockOnOpen;
                Task attempt = UnlockAsync(startupPassword!);
                startupPassword = null;
                await attempt;
            }
        }

        private async void OnUnlock(object? sender, RoutedEventArgs e)
        {
            if (_busy)
                return;

            // Read the password and clear it from the box immediately; it lives only as the argument
            // to this one open pass.
            string password = PasswordInput.Text ?? string.Empty;
            PasswordInput.Clear();
            await UnlockAsync(password);
        }

        private async Task UnlockAsync(string password)
        {
            List<VaultRow> targets = _rows.Where(r => r.Session == null).ToList();
            if (targets.Count == 0)
                return;

            _busy = true;
            SetEnabled(false);
            StatusText.Text = "Unlocking…";

            // Try the password against every still-locked vault off the UI thread.
            List<(VaultRow row, VaultSession? session, string status)> results =
                await Task.Run(() =>
                {
                    var list = new List<(VaultRow, VaultSession?, string)>(targets.Count);
                    foreach (VaultRow r in targets)
                    {
                        try
                        {
                            list.Add((r, VaultSession.Open(r.Path, password), "Unlocked"));
                        }
                        catch (VaultOpenException ex)
                        {
                            list.Add((r, null, ex.Error == VaultOpenError.WrongPassword
                                ? "Wrong password"
                                : "Not a readable vault"));
                        }
                        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                        {
                            list.Add((r, null, "Unreadable (locked/moved)"));
                        }
                        catch (Exception)
                        {
                            list.Add((r, null, "Could not open"));
                        }
                    }
                    return list;
                });

            // If the dialog was closed while we were unlocking, drop every session we just opened.
            if (_closed)
            {
                foreach ((_, VaultSession? s, _) in results)
                    s?.Dispose();
                return;
            }

            foreach ((VaultRow row, VaultSession? session, string status) in results)
            {
                row.Session = session;
                row.Status = session != null ? "Unlocked ✓" : status;
            }

            _busy = false;

            List<VaultRow> remaining = _rows.Where(r => r.Session == null).ToList();
            if (remaining.Count == 0)
            {
                // All open: hand the whole set to the window, in the order they were selected.
                _handedOff = true;
                Close(_rows.Select(r => r.Session!).ToList());
                return;
            }

            PasswordInput.IsVisible = UnlockButton.IsVisible = true;
            SetEnabled(true);
            PasswordInput.Focus();

            int opened = _rows.Count - remaining.Count;
            int wrong = remaining.Count(r => r.Status == "Wrong password");
            int stuck = remaining.Count - wrong;   // unreadable / not-a-vault: a password won't help

            string msg = opened > 0
                ? $"{opened} of {_rows.Count} unlocked. "
                : string.Empty;
            if (wrong > 0)
                msg += $"Enter the password for the remaining {wrong}, or Cancel. ";
            if (stuck > 0)
                msg += $"{stuck} can't be read (locked, moved, or not a vault) and must be fixed outside MangoSeal — Cancel to go back.";
            StatusText.Text = msg.TrimEnd();
        }

        private void OnCancel(object? sender, RoutedEventArgs e) => Close(null);

        // Any close that isn't a successful hand-off (Cancel, the window's X, or a mid-unlock close)
        // must dispose whatever sessions are already open so their keys are zeroed.
        private void OnClosing(object? sender, WindowClosingEventArgs e)
        {
            _closed = true;
            if (_handedOff)
                return;
            foreach (VaultRow r in _rows)
            {
                r.Session?.Dispose();
                r.Session = null;
            }
        }

        private void SetEnabled(bool enabled)
        {
            PasswordInput.IsEnabled = enabled;
            UnlockButton.IsEnabled = enabled;
        }
    }

    // One line in the unlock list: a selected vault, its display name, live status, and (once opened)
    // its session. Status is observable so the list reflects each unlock attempt; Session is plain
    // state the dialog reads/clears and is never bound.
    public sealed class VaultRow : INotifyPropertyChanged
    {
        private string _status = "Pending";

        public VaultRow(string path)
        {
            Path = path;
            Name = FolderName(path);
        }

        public string Path { get; }
        public string Name { get; }

        public VaultSession? Session { get; set; }

        public string Status
        {
            get => _status;
            set
            {
                if (_status == value)
                    return;
                _status = value;
                PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(Status)));
            }
        }

        public event PropertyChangedEventHandler? PropertyChanged;

        private static string FolderName(string path)
        {
            string trimmed = path.TrimEnd(
                System.IO.Path.DirectorySeparatorChar, System.IO.Path.AltDirectorySeparatorChar);
            string name = System.IO.Path.GetFileName(trimmed);
            return string.IsNullOrEmpty(name) ? trimmed : name;
        }
    }
}
