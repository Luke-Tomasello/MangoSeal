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
using Avalonia.Threading;
using MangoSeal.Core;
using MangoSeal.Gui.ViewModels;

namespace MangoSeal.Gui
{
    // Modal extraction over one or several jobs - one per vault, each with its own destination
    // subfolder and selection (empty selection = the whole vault). It runs each job's live session off
    // the UI thread, in sequence, showing progress through the file in flight up top and appending a
    // per-vault result row below as each finishes (same two-panel shape as the integrity dialog). When
    // a destination file exists, Core calls back per file; the callback hops to the UI thread to show
    // the overwrite prompt and blocks the worker until answered (All/SkipAll stick in Core). Read-only
    // on the vault: the sessions belong to the main window and are never disposed here - close only
    // stops the run via the token.
    public partial class ExtractDialog : Window
    {
        private static readonly IBrush OkBrush = new SolidColorBrush(Color.FromRgb(0x2E, 0x7D, 0x32));
        private static readonly IBrush BadBrush = new SolidColorBrush(Color.FromRgb(0xC6, 0x28, 0x28));
        private static readonly IBrush WarnBrush = new SolidColorBrush(Color.FromRgb(0xB0, 0x6A, 0x00));

        private readonly IReadOnlyList<ExtractJob> _jobs;
        private readonly ObservableCollection<TestRow> _rows = new();
        private readonly CancellationTokenSource _cts = new();
        private bool _done;
        private bool _closed;

        public StatusMessage? CompletionStatus { get; private set; }

        // Parameterless ctor for the XAML tooling; the real one supplies the jobs.
        public ExtractDialog() : this(System.Array.Empty<ExtractJob>()) { }

        public ExtractDialog(IReadOnlyList<ExtractJob> jobs)
        {
            InitializeComponent();
            _jobs = jobs;
            ResultsList.ItemsSource = _rows;

            Closing += OnClosing;
            Opened += async (_, _) => await RunAsync();
        }

        private async Task RunAsync()
        {
            var work = Stopwatch.StartNew();
            int n = _jobs.Count;
            int okJobs = 0, badJobs = 0;
            bool cancelled = false;
            bool skippedContent = false;

            // Core invokes this per conflicting file (Ask mode) on the extraction worker thread. Hop to
            // the UI thread to prompt, blocking the worker until the user answers. Once the window is
            // gone or cancelled, answer Cancel without prompting.
            OverwriteChoice OnConflict(string destPath)
            {
                if (_closed || _cts.IsCancellationRequested)
                    return OverwriteChoice.Cancel;
                return Dispatcher.UIThread.InvokeAsync(() => AskOverwrite(destPath)).GetAwaiter().GetResult();
            }

            for (int i = 0; i < n; i++)
            {
                if (_cts.IsCancellationRequested) { cancelled = true; break; }

                ExtractJob job = _jobs[i];
                string vault = job.Session.Name;
                string sub = System.IO.Path.GetFileName(job.DestFull);
                string name = $"{vault} → {sub}";
                int idx = i + 1;
                string head = $"Exporting “{vault}”  (vault {idx} of {n})";
                ProgressLine.Text = head;
                Bar.Value = 0;
                Bar.Maximum = 1;

                var progress = new Progress<ExtractProgress>(p =>
                {
                    Bar.Maximum = p.Total <= 0 ? 1 : p.Total;
                    Bar.Value = p.Done;
                    ProgressLine.Text = p.Total > 0 ? $"{head}   {p.Done:n0} / {p.Total:n0}" : head;
                });

                try
                {
                    ExtractPlan plan = await Task.Run(
                        () => job.Session.ResolveSelection(job.Only), _cts.Token);
                    ExtractResult r = await Task.Run(
                        () => job.Session.Extract(plan, job.DestFull, false, OnConflict, progress, _cts.Token),
                        _cts.Token);

                    if (_closed)
                        return;

                    string detail = Describe(r, plan);
                    skippedContent |= r.Skipped > 0 || plan.DamagedBranches.Count > 0 || plan.Unmatched.Count > 0;
                    if (r.Cancelled)
                    {
                        _rows.Add(new TestRow(name, "—", "Cancelled", detail, WarnBrush));
                        cancelled = true;
                        break;
                    }
                    if (r.Failed > 0)
                    {
                        badJobs++;
                        _rows.Add(new TestRow(name, "✗", "FAILED", detail, BadBrush));
                    }
                    else
                    {
                        okJobs++;
                        _rows.Add(new TestRow(name, "✓", "OK", detail, OkBrush));
                    }
                }
                catch (OperationCanceledException)
                {
                    if (_closed)
                        return;
                    _rows.Add(new TestRow(name, "—", "Cancelled",
                        "Stopped before completion.", WarnBrush));
                    cancelled = true;
                    break;
                }
                catch (InvalidOperationException ex)
                {
                    if (_closed)
                        return;
                    badJobs++;
                    _rows.Add(new TestRow(name, "✗", "FAILED", ex.Message, BadBrush));
                }
                catch (Exception ex)
                {
                    if (_closed)
                        return;
                    badJobs++;
                    _rows.Add(new TestRow(name, "✗", "Error", ex.Message, BadBrush));
                }
            }

            string verdict = BuildVerdict(okJobs, badJobs, cancelled);
            (string summary, StatusTone tone) = (cancelled, badJobs > 0, skippedContent) switch
            {
                (true, _, _) => ("Export cancelled", StatusTone.Warning),
                (_, true, _) => ($"Export problems in {badJobs:n0} vault{Plural(badJobs)}", StatusTone.Error),
                (_, _, true) => ("Export complete with skips", StatusTone.Warning),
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

        private async Task<OverwriteChoice> AskOverwrite(string destPath)
        {
            var dlg = new ConflictDialog(destPath);
            OverwriteChoice? c = await dlg.ShowDialog<OverwriteChoice?>(this);
            return c ?? OverwriteChoice.Cancel;   // closing the prompt (X) means Cancel, never overwrite
        }

        // While running, Cancel asks the extraction to stop between files and keeps the rows gathered;
        // once done it is Close.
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

        // Closing for any reason must stop a running extraction but must NOT dispose the sessions - the
        // main window owns them and keeps browsing them.
        private void OnClosing(object? sender, WindowClosingEventArgs e)
        {
            _closed = true;
            _cts.Cancel();
        }

        private static string Describe(ExtractResult r, ExtractPlan plan)
        {
            var parts = new List<string> { $"{r.Extracted:n0} exported" };
            if (r.Skipped > 0)
                parts.Add($"{r.Skipped:n0} skipped");
            if (r.Failed > 0)
                parts.Add($"{r.Failed:n0} failed");
            if (plan.DamagedBranches.Count > 0)
                parts.Add($"{plan.DamagedBranches.Count:n0} damaged branch{(plan.DamagedBranches.Count == 1 ? "" : "es")} skipped");
            if (plan.Unmatched.Count > 0)
                parts.Add($"{plan.Unmatched.Count:n0} not found");
            return string.Join(", ", parts);
        }

        private string BuildVerdict(int okJobs, int badJobs, bool cancelled)
        {
            int done = okJobs + badJobs;
            if (cancelled)
                return $"Cancelled — {done:n0} of {_jobs.Count:n0} vault{Plural(_jobs.Count)} finished.";
            if (badJobs == 0)
                return _jobs.Count == 1
                    ? "Export complete."
                    : $"Export complete for {okJobs:n0} vault{Plural(okJobs)}.";
            return $"{badJobs:n0} of {done:n0} vault{Plural(done)} had problems.";
        }

        private static string Plural(int n) => n == 1 ? "" : "s";
    }

    // One extraction job: a vault's live session, the tree-rooted ORIGINAL paths to extract (empty =
    // the whole vault), and the absolute destination folder for this vault (already made unique).
    public sealed class ExtractJob
    {
        public ExtractJob(VaultSession session, IReadOnlyList<string> only, string destFull)
        {
            Session = session;
            Only = only;
            DestFull = destFull;
        }

        public VaultSession Session { get; }
        public IReadOnlyList<string> Only { get; }
        public string DestFull { get; }
    }
}
