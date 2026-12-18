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
using Avalonia.Interactivity;
using MangoSeal.Core;

namespace MangoSeal.Gui
{
    // The per-file overwrite prompt shown over the extract window when a destination file already
    // exists. It returns one OverwriteChoice; All / SkipAll are made sticky by Core (it stops asking
    // after one), and Cancel stops the whole extraction. Closing it with the X returns nothing, which
    // the caller reads as Cancel - closing the prompt never silently overwrites.
    public partial class ConflictDialog : Window
    {
        public ConflictDialog() : this(string.Empty) { }

        public ConflictDialog(string destPath)
        {
            InitializeComponent();
            PathText.Text = destPath;
        }

        private void OnYes(object? sender, RoutedEventArgs e) => Close(OverwriteChoice.Yes);
        private void OnNo(object? sender, RoutedEventArgs e) => Close(OverwriteChoice.No);
        private void OnAll(object? sender, RoutedEventArgs e) => Close(OverwriteChoice.All);
        private void OnSkipAll(object? sender, RoutedEventArgs e) => Close(OverwriteChoice.SkipAll);
        private void OnCancel(object? sender, RoutedEventArgs e) => Close(OverwriteChoice.Cancel);
    }
}
