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

using MangoSeal.Core;

namespace MangoSeal.Gui.ViewModels
{
    // A display wrapper around a read-only Core PeekNode: the browse tree the TreeView binds to. Built
    // once when a vault opens (the whole name tree is already in memory), so it is a plain immutable
    // snapshot - the Core view it mirrors is never mutated. IsExpanded lets the window open the root.
    public sealed class VaultNode
    {
        public string Name { get; }
        public bool IsDir { get; }
        public bool IsFile => !IsDir;        // selects the file glyph in the row template
        public bool IsDamaged { get; }
        public IReadOnlyList<VaultNode> Children { get; }

        // Where this node's sealed bytes live, so the status bar can size the selected folder's
        // direct files from metadata: SealedRoot is the owning vault's sealed root; RelTokenPath is
        // the "/"-joined tokenized path within it (empty on a vault root). Files only need these.
        public string SealedRoot { get; }
        public string RelTokenPath { get; }

        // Tree-rooted ORIGINAL (decrypted) path of this node, "/"-joined, empty on a vault root. This
        // is the selector Extract matches on (VaultSession.ResolveSelection works in original paths) -
        // the original-name counterpart of RelTokenPath.
        public string OrigRelPath { get; }

        // Set by the view model (root only) before binding; the TreeView reads it to expand the root.
        public bool IsExpanded { get; set; }

        // Set by the view model on ROOT nodes only: the vault's sealed path, shown as the row tooltip
        // so a domain of several vaults can disambiguate same-named folders. Null on child nodes
        // (no tooltip).
        public string? PathHint { get; set; }

        // The row label: the name, with a trailing "/" to mark a folder. The glyph already says
        // folder-vs-file, but the slash keeps the familiar convention (and reads well copied/aloud).
        public string Label { get; }

        // Shown only on a damaged branch, in its own styled run so the warning reads as a warning
        // rather than as part of the folder name.
        public string DamagedNote => "(damaged — subfolder catalog missing)";

        public VaultNode(PeekNode node, string sealedRoot, string origRelPath)
        {
            Name = node.Name;
            IsDir = node.IsDir;
            IsDamaged = node.Damaged;
            SealedRoot = sealedRoot;
            RelTokenPath = node.RelTokenPath;
            OrigRelPath = origRelPath;

            var kids = new List<VaultNode>(node.Children.Count);
            foreach (PeekNode child in node.Children)
            {
                string childOrig = origRelPath.Length == 0 ? child.Name : origRelPath + "/" + child.Name;
                kids.Add(new VaultNode(child, sealedRoot, childOrig));
            }
            Children = kids;

            Label = Name + (IsDir ? "/" : string.Empty);
        }
    }
}
