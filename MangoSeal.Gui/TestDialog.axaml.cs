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
    // Check the selected items in each vault's live session off the UI thread. Quick checks file
    // structure and Full authenticates the contents. Each vault gets one result row. The main
    // window owns the sessions, which stay open for browsing after a check.
    public partial class TestDialog : Window
    {
        private static readonly IBrush OkBrush = new SolidColorBrush(Color.FromRgb(0x2E, 0x7D, 0x32));
        private static readonly IBrush BadBrush = new SolidColorBrush(Color.FromRgb(0xC6, 0x28, 0x28));
        private static readonly IBrush WarnBrush = new SolidColorBrush(Color.FromRgb(0xB0, 0x6A, 0x00));

        private readonly IReadOnlyList<VaultSession> _sessions;
        private readonly ILookup<string, string> _pathsByVault;
        private readonly bool _quick;   // quick = cheap structural check; full = the AES-GCM pass
        private readonly ObservableCollection<TestRow> _rows = new();
        private readonly CancellationTokenSource _cts = new();
        private bool _done;      // the run has finished (or been stopped); the button now closes
        private bool _closed;    // the window went away mid-run; stop touching its controls

        public StatusMessage? CompletionStatus { get; private set; }

        // Parameterless ctor for the XAML tooling; the real one supplies the vaults to test.
        public TestDialog() : this(System.Array.Empty<VaultSession>(), false) { }

        public TestDialog(IReadOnlyList<VaultSession> sessions, bool quick, IReadOnlyList<VaultNode>? selected = null)
        {
            InitializeComponent();
            _sessions = sessions;
            _pathsByVault = (selected ?? Array.Empty<VaultNode>())
                .ToLookup(node => node.SealedRoot, node => node.OrigRelPath, StringComparer.Ordinal);
            _quick = quick;
            Title = quick ? "Quick integrity check" : "Full integrity check";
            ResultsList.ItemsSource = _rows;

            Closing += OnClosing;
            Opened += async (_, _) => await RunAsync();
        }

        private async Task RunAsync()
        {
            var work = Stopwatch.StartNew();
            int n = _sessions.Count;
            int okVaults = 0, badVaults = 0;

            for (int i = 0; i < n; i++)
            {
                if (_cts.IsCancellationRequested)
                    break;

                VaultSession s = _sessions[i];
                string[] paths = _pathsByVault[s.SealedRoot].ToArray();
                int idx = i + 1;
                string head = $"{(_quick ? "Checking" : "Verifying")} “{s.Name}”  (vault {idx} of {n})";
                ProgressLine.Text = head;
                Bar.Value = 0;
                Bar.Maximum = 1;

                var progress = new Progress<VerifyProgress>(p =>
                {
                    Bar.Maximum = p.Total <= 0 ? 1 : p.Total;
                    Bar.Value = p.Done;
                    ProgressLine.Text = p.Total > 0 ? $"{head}   {p.Done:n0} / {p.Total:n0}" : head;
                });

                TestRow row;
                try
                {
                    VerifyResult r = await Task.Run(
                        () => s.VerifySelection(_quick, paths, progress, _cts.Token), _cts.Token);

                    if (_closed)
                        return;

                    if (r.Failed == 0 && r.DamagedBranches.Count == 0)
                    {
                        okVaults++;
                        string detail = $"{r.Ok:n0} file{Plural(r.Ok)} {PassWord}";
                        if (paths.Length == 1 && paths[0].Length > 0)
                            detail = $"{paths[0]} · {detail}";

                        row = new TestRow(s.Name, "✓", "OK", detail, OkBrush);
                    }
                    else
                    {
                        badVaults++;
                        row = new TestRow(s.Name, "✗", "FAILED", Describe(r), BadBrush);
                    }
                }
                catch (OperationCanceledException)
                {
                    if (_closed)
                        return;
                    _rows.Add(new TestRow(s.Name, "—", "Cancelled",
                        "Verification stopped before completion.", WarnBrush));
                    break;
                }
                catch (Exception ex)
                {
                    if (_closed)
                        return;
                    badVaults++;
                    row = new TestRow(s.Name, "✗", "Error", ex.Message, BadBrush);
                }

                _rows.Add(row!);
            }

            bool cancelled = _cts.IsCancellationRequested && okVaults + badVaults < n;
            string verdict = BuildVerdict(okVaults, badVaults, cancelled);
            (string summary, StatusTone tone) = (cancelled, badVaults > 0) switch
            {
                (true, _) => ("Integrity check cancelled", StatusTone.Warning),
                (_, true) => ($"Integrity problems in {badVaults:n0} vault{Plural(badVaults)}", StatusTone.Error),
                _ => (verdict, StatusTone.Success),
            };
            CompletionStatus = StatusMessage.Timed(summary, work.Elapsed, tone);

            _done = true;
            Bar.Maximum = 1;
            Bar.Value = 1;
            ProgressLine.Text = verdict;
            ActionButton.Content = "Close";
            ActionButton.IsEnabled = true;
        }

        // While running, this is Cancel: ask the pass to stop between files and keep the window open so
        // the finished and cancelled rows stay visible. Once the run is done, it is Close.
        private void OnAction(object? sender, RoutedEventArgs e)
        {
            if (_done)
            {
                Close();
                return;
            }

            _cts.Cancel();
            ActionButton.IsEnabled = false;
            ProgressLine.Text = "Cancelling…";
        }

        // The window closing for any reason (X, Esc-while-done, close) must stop a running pass, but
        // must NOT dispose the sessions - the main window owns them and keeps browsing them.
        private void OnClosing(object? sender, WindowClosingEventArgs e)
        {
            _closed = true;
            _cts.Cancel();
        }

        private string Describe(VerifyResult r)
        {
            var parts = new List<string>();
            if (r.Failed > 0)
                parts.Add($"{r.Failed:n0} of {r.Total:n0} file{Plural(r.Total)} failed");
            if (r.DamagedBranches.Count > 0)
                parts.Add($"{r.DamagedBranches.Count:n0} damaged branch{(r.DamagedBranches.Count == 1 ? "" : "es")}");
            var details = new List<string> { string.Join(", ", parts) };
            foreach (var (path, reason) in r.Failures)
                details.Add(string.IsNullOrEmpty(reason) ? path : $"{path} — {reason}");
            foreach (string path in r.DamagedBranches)
                details.Add($"{path} — subfolder catalog missing");

            return string.Join("\n", details);
        }

        private string BuildVerdict(int okVaults, int badVaults, bool cancelled)
        {
            int tested = okVaults + badVaults;
            if (cancelled)
                return $"Cancelled — {tested:n0} of {_sessions.Count:n0} vault{Plural(_sessions.Count)} tested.";
            if (badVaults == 0)
                return _sessions.Count == 1
                    ? (_quick ? "Quick check passed." : "Integrity verified.")
                    : $"Integrity check passed in {okVaults:n0} vault{Plural(okVaults)}.";
            return $"{badVaults:n0} of {tested:n0} vault{Plural(tested)} had problems.";
        }

        // "checked" for the quick structural pass, "verified" for the full AES-GCM pass.
        private string PassWord => _quick ? "checked" : "verified";

        private static string Plural(int n) => n == 1 ? "" : "s";
    }

    // One line in the results list: a finished vault's name, a glyph + outcome word + detail, and the
    // accent brush that colors the glyph and outcome (green ok / red failed / amber cancelled). Built
    // once when a vault finishes and never mutated, so plain properties are enough.
    public sealed class TestRow
    {
        public TestRow(string name, string glyph, string outcome, string detail, IBrush accent)
        {
            Name = name;
            Glyph = glyph;
            Outcome = outcome;
            Detail = detail;
            Accent = accent;
        }

        public string Name { get; }
        public string Glyph { get; }
        public string Outcome { get; }
        public string Detail { get; }
        public IBrush Accent { get; }
    }
}
