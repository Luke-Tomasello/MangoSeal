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
using System.Runtime.CompilerServices;
using MangoSeal.Core;

namespace MangoSeal.Gui.ViewModels
{
    // State for the one window: the ACTIVE DOMAIN - one or several vaults opened together as a set -
    // and the status line. The set is fixed for its lifetime: whatever you open initially (one vault,
    // or several multi-selected in the picker) IS the domain. There is no "open another vault" into an
    // existing domain; opening again replaces the whole set. The candidate(s) being opened live entirely
    // in the modal unlock dialog, which hands back ready sessions only on success. Every open session
    // stays alive from a successful open until Lock or window close, when its keys are zeroed.
    // Browse and Find use the in-memory names loaded when each vault opens.
    public sealed class MainViewModel : INotifyPropertyChanged, IDisposable
    {
        // The vaults of the active domain (empty when nothing is open). Order mirrors Roots.
        private readonly List<VaultSession> _sessions = new();

        private string? _activePath;   // the single vault's path, only when exactly one is open
        private string _breadcrumbText = string.Empty;
        private string? _breadcrumbTooltip;
        private string _status = "Choose Open to browse one or more sealed vaults.";
        private StatusMessage _selectionStatus = new(string.Empty);
        private StatusMessage? _temporaryStatus;
        private string _detailText = string.Empty;
        private string _detailTooltip = string.Empty;
        private bool _isOpen;

        // The browse tree the TreeView binds to: one root node per vault in the domain.
        public ObservableCollection<VaultNode> Roots { get; } = new();

        public bool IsOpen
        {
            get => _isOpen;
            private set
            {
                if (Set(ref _isOpen, value))
                {
                    Raise(nameof(CanLock));
                    Raise(nameof(WindowTitle));
                    Raise(nameof(ShowActivePath));
                    Raise(nameof(ShowStatusBar));
                }
            }
        }

        public string? ActivePath
        {
            get => _activePath;
            private set { if (Set(ref _activePath, value)) Raise(nameof(ShowActivePath)); }
        }

        // Before a tree selection, a single vault shows its filesystem path.
        public bool ShowActivePath => _isOpen && _sessions.Count == 1 && !string.IsNullOrEmpty(_activePath);

        public string BreadcrumbText
        {
            get => _breadcrumbText;
            private set => Set(ref _breadcrumbText, value);
        }

        public string? BreadcrumbTooltip
        {
            get => _breadcrumbTooltip;
            private set => Set(ref _breadcrumbTooltip, value);
        }

        public string Status
        {
            get => _status;
            internal set => Set(ref _status, value);
        }

        // Keep the selection summary current while a temporary message occupies the left pane.
        public string SelectionText
        {
            get => _selectionStatus.Text;
            private set
            {
                if (Set(ref _selectionStatus, new StatusMessage(value)) && !HasTemporaryStatus)
                    Raise(nameof(LeftStatus));
            }
        }

        public StatusMessage LeftStatus => _temporaryStatus ?? _selectionStatus;

        public bool HasTemporaryStatus => _temporaryStatus != null;

        public bool ShowStatusBar => IsOpen || HasTemporaryStatus;

        public void SetTemporaryStatus(StatusMessage? message)
        {
            if (!Set(ref _temporaryStatus, message, nameof(HasTemporaryStatus)))
                return;

            Raise(nameof(LeftStatus));
            Raise(nameof(ShowStatusBar));
        }

        // Status-bar RIGHT segment: a readout describing the selected item (a folder's immediate
        // contents, or a file's own size), or the domain root when nothing is selected; blank on a
        // multi-selection. Driven by UpdateStatus on selection change.
        public string DetailText
        {
            get => _detailText;
            private set => Set(ref _detailText, value);
        }

        // Tooltip on the detail: the exact on-disk byte count (which DetailText rounds to KB/MB/GB).
        public string DetailTooltip
        {
            get => _detailTooltip;
            private set => Set(ref _detailTooltip, value);
        }

        public string WindowTitle =>
            !_isOpen ? "MangoSeal"
            : _sessions.Count == 1 ? $"{_sessions[0].Name} — MangoSeal"
            : $"{_sessions.Count:n0} vaults — MangoSeal";

        // Closing the open vaults also clears the session keys.
        public bool CanLock => _isOpen;

        // Install a freshly unlocked set as the active domain: dispose (lock) whatever was open, then
        // show the new set. Called only after the unlock dialog has succeeded, so every session is
        // already live - the old domain is locked at this point, not before.
        public void OpenDomain(IReadOnlyList<VaultSession> sessions)
        {
            DisposeAll();
            _sessions.AddRange(sessions);

            // A single vault opens expanded (you're inside it); a multi-vault domain shows its roots
            // collapsed so you see the list of vaults first and expand what you want.
            bool single = _sessions.Count == 1;

            Roots.Clear();
            foreach (VaultSession s in _sessions)
                Roots.Add(new VaultNode(s.Root, s.SealedRoot, string.Empty) { IsExpanded = single, PathHint = s.SealedRoot });

            ActivePath = single ? _sessions[0].SealedRoot : null;
            Status = string.Empty;
            IsOpen = true;
            Raise(nameof(WindowTitle));  // the domain can change while IsOpen stays true
            UpdateStatus(Array.Empty<VaultNode>());   // initial readout: the domain root
        }

        // Replace the session and tokenized tree after a successful rekey. If reopening fails,
        // remove that vault from the open set so the view never uses its previous keys.
        internal void ReplaceSession(VaultSession previous, VaultSession? replacement)
        {
            int index = _sessions.IndexOf(previous);
            if (index < 0)
            {
                replacement?.Dispose();
                return;
            }

            previous.Dispose();
            if (replacement == null)
            {
                _sessions.RemoveAt(index);
                Roots.RemoveAt(index);
            }
            else
            {
                bool expanded = Roots[index].IsExpanded;
                _sessions[index] = replacement;
                Roots[index] = new VaultNode(replacement.Root, replacement.SealedRoot, string.Empty)
                {
                    IsExpanded = expanded,
                    PathHint = replacement.SealedRoot,
                };
            }

            ActivePath = _sessions.Count == 1 ? _sessions[0].SealedRoot : null;
            IsOpen = _sessions.Count > 0;
            Raise(nameof(WindowTitle));
            UpdateStatus(Array.Empty<VaultNode>());
        }

        // Close the active domain immediately: clear the view and dispose every session (zeroing keys).
        public void Lock()
        {
            DisposeAll();
            Roots.Clear();

            ActivePath = null;
            IsOpen = false;
            UpdateStatus(Array.Empty<VaultNode>());
            Status = "Locked. The keys have been cleared.";
        }

        // The sessions the selection touches, grouped by the vault's sealed path.
        // With an empty selection, return every open session.
        public IReadOnlyList<VaultSession> SessionsFor(IReadOnlyList<VaultNode> selected)
        {
            if (selected.Count == 0)
                return _sessions.ToList();

            var wanted = new HashSet<string>(StringComparer.Ordinal);
            foreach (VaultNode n in selected)
                wanted.Add(n.SealedRoot);
            return _sessions.Where(s => wanted.Contains(s.SealedRoot)).ToList();
        }

        // Visit every node in browse order, including collapsed branches and the vault roots.
        // Keep the path to each hit so the window can reveal it without searching the tree again.
        public IReadOnlyList<VaultMatch> FindMatches(string? query)
        {
            if (string.IsNullOrEmpty(query))
                return Array.Empty<VaultMatch>();

            var matches = new List<VaultMatch>();
            var ancestors = new List<VaultNode>();
            foreach (VaultNode root in Roots)
                Visit(root);

            return matches;

            void Visit(VaultNode node)
            {
                if (node.Name.Contains(query, StringComparison.OrdinalIgnoreCase))
                    matches.Add(new VaultMatch(node, ancestors.ToArray()));

                if (node.Children.Count == 0)
                    return;

                ancestors.Add(node);
                foreach (VaultNode child in node.Children)
                    Visit(child);
                ancestors.RemoveAt(ancestors.Count - 1);
            }
        }

        // Update the status bar from the current tree selection. The left segment names what's
        // selected; the right segment describes a single selected item (a folder's immediate
        // contents, or a file's own size), or the domain root when nothing is selected, and is left
        // blank on a multi-selection (a single item's total beside "N selected" would mislead).
        // Sizes are computed here, on selection change, so unlock does no size work.
        public void UpdateStatus(IReadOnlyList<VaultNode> selected)
        {
            if (!_isOpen)
            {
                SetBreadcrumb(null);
                SelectionText = string.Empty;
                DetailText = string.Empty;
                DetailTooltip = string.Empty;
                return;
            }

            if (selected.Count == 0)
            {
                SetBreadcrumb(null);
                SelectionText = string.Empty;
                SetRootDetail();
                return;
            }

            int folders = 0;
            foreach (VaultNode n in selected)
                if (n.IsDir) folders++;
            int files = selected.Count - folders;
            SelectionText = DescribeSelection(folders, files);

            if (selected.Count == 1)
            {
                SetBreadcrumb(selected[0]);
                SetItemDetail(selected[0]);
            }
            else
            {
                SetSelectionBreadcrumb(selected, folders, files);
                DetailText = string.Empty;    // a lone total beside "N selected" would read as all N
                DetailTooltip = string.Empty;
            }
        }

        // The single-row tooltip disambiguates identical vault names and shows the full breadcrumb.
        private void SetBreadcrumb(VaultNode? node)
        {
            if (node == null)
            {
                BreadcrumbText = _isOpen ? ActivePath ?? "Vaults" : string.Empty;
                BreadcrumbTooltip = ShowActivePath ? ActivePath : null;
                return;
            }

            string vaultName = node.OrigRelPath.Length == 0 ? node.Name : Path.GetFileName(node.SealedRoot);
            BreadcrumbText = FormatBreadcrumb(vaultName, node.OrigRelPath);
            BreadcrumbTooltip = $"{BreadcrumbText}{Environment.NewLine}{node.SealedRoot}";
        }

        private void SetSelectionBreadcrumb(IReadOnlyList<VaultNode> selected, int directories, int files)
        {
            int count = selected.Count;
            int vaultRoots = selected.Count(node => node.OrigRelPath.Length == 0);
            int folders = directories - vaultRoots;
            int vaults = selected.Select(node => node.SealedRoot).Distinct(StringComparer.Ordinal).Count();

            string kind = count == vaultRoots ? "vaults"
                : count == folders ? "folders"
                : count == files ? "files"
                : "items";
            string scope = vaults > 1 && count != vaultRoots ? $" across {vaults:n0} vaults" : string.Empty;
            BreadcrumbText = $"{count:n0} {kind} selected{scope}";

            var breakdown = new List<string>(3);
            if (vaultRoots > 0)
                breakdown.Add($"{vaultRoots:n0} vault{Plural(vaultRoots)}");
            if (folders > 0)
                breakdown.Add($"{folders:n0} folder{Plural(folders)}");
            if (files > 0)
                breakdown.Add($"{files:n0} file{Plural(files)}");

            // A tooltip can show a useful path preview even after Select All in a large vault.
            const int pathLimit = 10;
            var paths = selected.Take(pathLimit).Select(node => FormatBreadcrumb(node.SealedRoot, node.OrigRelPath));
            if (count > pathLimit)
                paths = paths.Append($"… and {count - pathLimit:n0} more");

            BreadcrumbTooltip = string.Join(Environment.NewLine, paths.Prepend(string.Join(", ", breakdown)));
        }

        private static string FormatBreadcrumb(string vault, string relativePath) =>
            relativePath.Length == 0 ? vault : $"{vault} › {relativePath.Replace("/", " › ")}";

        // No selection: describe the domain root. With several vaults that is just "N vaults"; with a
        // single vault there is no synthetic root, so describe that one vault's immediate contents (it
        // is the obvious subject, matching how the CLI opens you inside a lone vault).
        private void SetRootDetail()
        {
            if (_sessions.Count == 1 && Roots.Count == 1)
            {
                SetItemDetail(Roots[0]);
            }
            else
            {
                DetailText = $"{_sessions.Count:n0} vault{Plural(_sessions.Count)}";
                DetailTooltip = string.Empty;
            }
        }

        // Describe one item on the right: a folder by its immediate children + their sealed size; a
        // file by its own sealed size; a damaged folder plainly (its contents cannot be read).
        private void SetItemDetail(VaultNode node)
        {
            if (!node.IsDir)
            {
                long? size = TryFileSize(node);
                if (size is long b)
                {
                    DetailText = $"{node.Name} · {FormatBytes(b)} sealed";
                    DetailTooltip = $"{b:n0} bytes";
                }
                else
                {
                    DetailText = $"{node.Name} · Size unavailable";
                    DetailTooltip = string.Empty;
                }
                return;
            }

            if (node.IsDamaged)
            {
                DetailText = $"{node.Name} · damaged — subfolder catalog missing";
                DetailTooltip = string.Empty;
                return;
            }

            int folders = 0;
            foreach (VaultNode c in node.Children)
                if (c.IsDir) folders++;
            int files = node.Children.Count - folders;

            (long bytes, bool complete) = SumImmediateFiles(node.Children);
            string size2 = complete ? $"{FormatBytes(bytes)} sealed" : "Size unavailable";
            DetailText = $"{node.Name} · {folders:n0} folder{Plural(folders)}, {files:n0} file{Plural(files)} · {size2}";
            DetailTooltip = complete ? $"{bytes:n0} bytes" : string.Empty;
        }

        private static string DescribeSelection(int folders, int files)
        {
            if (folders > 0 && files > 0)
                return $"{folders:n0} folder{Plural(folders)} and {files:n0} file{Plural(files)} selected";
            if (folders > 0)
                return $"{folders:n0} folder{Plural(folders)} selected";
            if (files > 0)
                return $"{files:n0} file{Plural(files)} selected";
            return string.Empty;
        }

        // Sum the SEALED on-disk size of the direct FILE children (metadata only, no file opens). If
        // any file's size can't be read, report incomplete so the caller shows "Size unavailable"
        // rather than a silent undercount.
        private static (long bytes, bool complete) SumImmediateFiles(IReadOnlyList<VaultNode> children)
        {
            long total = 0;
            bool complete = true;
            foreach (VaultNode c in children)
            {
                if (c.IsDir) continue;
                long? s = TryFileSize(c);
                if (s is long v) total += v;
                else complete = false;
            }
            return (total, complete);
        }

        // Human-readable size using binary (1024) breakpoints, like Windows Explorer: raw bytes under
        // 1 KB, otherwise one decimal in the largest fitting unit.
        private static string FormatBytes(long bytes)
        {
            const double KB = 1024d, MB = KB * 1024, GB = MB * 1024, TB = GB * 1024;
            if (bytes < 1024) return $"{bytes} bytes";
            if (bytes < MB) return $"{bytes / KB:0.0} KB";
            if (bytes < GB) return $"{bytes / MB:0.0} MB";
            if (bytes < TB) return $"{bytes / GB:0.0} GB";
            return $"{bytes / TB:0.0} TB";
        }

        // On-disk length of one sealed file from metadata (FileInfo opens no stream). The token path
        // is '/'-joined; map it to the OS separator to locate the file under the vault root. Null if
        // the file can't be read (moved / locked / disconnected).
        private static long? TryFileSize(VaultNode file)
        {
            try
            {
                string path = Path.Combine(
                    file.SealedRoot, file.RelTokenPath.Replace('/', Path.DirectorySeparatorChar));
                return new FileInfo(path).Length;
            }
            catch
            {
                return null;
            }
        }

        private static string Plural(int n) => n == 1 ? string.Empty : "s";

        public void Dispose() => DisposeAll();

        private void DisposeAll()
        {
            foreach (VaultSession s in _sessions)
                s.Dispose();
            _sessions.Clear();
        }

        // ── INotifyPropertyChanged ───────────────────────────────────────────────
        public event PropertyChangedEventHandler? PropertyChanged;

        private bool Set<T>(ref T field, T value, [CallerMemberName] string? name = null)
        {
            if (EqualityComparer<T>.Default.Equals(field, value))
                return false;
            field = value;
            Raise(name);
            return true;
        }

        private void Raise(string? name) =>
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
    }

    public readonly record struct VaultMatch(VaultNode Node, IReadOnlyList<VaultNode> Ancestors);
}
