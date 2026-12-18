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
using Avalonia.Platform;

namespace MangoSeal.Gui
{
    public partial class HelpDialog : Window
    {
        public HelpDialog() : this("Help", string.Empty) { }

        internal HelpDialog(string title, string text, bool showSupportLinks = false)
        {
            InitializeComponent();
            Title = title;
            HelpText.Text = text;
            SupportLinks.IsVisible = showSupportLinks;
        }

        internal static HelpDialog FromResource(string title, string fileName)
        {
            var uri = new Uri($"avares://MangoSeal.Gui/Assets/Help/{fileName}");
            using var reader = new StreamReader(AssetLoader.Open(uri));
            return new HelpDialog(title, reader.ReadToEnd());
        }

        private void OnClose(object? sender, RoutedEventArgs e) => Close();
    }
}
